package netrules

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// Remove tears down the committed data plane. The order is fixed: OUTPUT hooks
// first, then PREROUTING hooks, then the RPDB rule, then the routing table
// entry, then the owned chains. Only objects proven by the lease are touched;
// on any failed read or unexpected foreign object the lease is kept.
//
// Without a lease nothing may be deleted, but "nothing is left" must be proven
// by a read-only residue check: leftover NSB_ chains, jumps into them, RPDB
// rules referencing our resources or entries in our candidate routing tables
// are reported as an orphan that needs a human, never as a successful stop.
func (m *Manager) Remove(ctx context.Context) error {
	l, err := LoadLease(m.leasePath)
	if err != nil {
		return newErr("remove", KindUnknown, "租约不可解析，拒绝清理网络", false,
			"人工核对 "+m.leasePath+" 与 iptables 链", err.Error())
	}
	if l.IsLegacyUID() {
		// The old uid layout is not this code's layout: nothing in it can be
		// proven against the model, so no rule is touched and the operator is
		// told to stop it with the version that created it.
		return errLegacyUID("remove", l)
	}
	if l == nil {
		residue, rerr := m.residueCheck(ctx)
		if rerr != nil {
			return newErr("remove", KindUnknown, "无租约残留检查失败，不能当作已清理", true,
				"检查 ip/iptables 权限后重试", rerr.Error())
		}
		if len(residue) > 0 {
			return newErr("remove", KindOrphan, "无租约但存在 NakedSB 残留对象，所有权不明，需人工核对", false,
				"逐个核对下列残留对象后人工清理，再执行 sb recover", residue...)
		}
		return nil
	}
	// Without the xtables binaries nothing can be read or removed: the lease
	// cannot be honoured and absence cannot be proven, so this is unknown and
	// never a silent success.
	for _, ver := range leaseFamilies(l) {
		if _, err := m.Lookup(Bin(ver)); err != nil {
			return newErr("remove", KindUnknown, "找不到 "+Bin(ver)+"，无法撤销接管也无法证明已清理", true,
				"恢复系统 iptables 工具后重试", err.Error())
		}
	}
	rs := m.newReadSet()
	if err := m.teardown(ctx, l, rs); err != nil {
		return err
	}
	if err := RemoveLease(m.leasePath); err != nil {
		return newErr("remove", KindIO, "无法删除租约文件", true, "检查 run 目录权限", err.Error())
	}
	return nil
}

// residueCheck is the read-only residue check used when no lease exists. It
// reports NSB_OUT/NSB_PRE chains, jumps into them, RPDB rules that reference our
// candidate tables/priorities/marks and entries in our candidate routing
// tables. Nothing is deleted: objects whose ownership cannot be proven are
// left to a human. Any unreadable answer is an error, because absence can only
// be claimed from a complete read.
func (m *Manager) residueCheck(ctx context.Context) ([]string, error) {
	// Every read below must succeed and every tool must exist: absence can only
	// be claimed from a complete read. A missing xtables binary makes the check
	// impossible, which is unknown — never "clean".
	if _, err := m.Lookup(Bin(4)); err != nil {
		return nil, fmt.Errorf("找不到 iptables，无法证明内核无残留: %w", err)
	}
	rs := m.newReadSet()
	// IPv6 capability comes from stack.IPv6: a device without IPv6 must not be
	// asked for a tool it does not have, and an undecidable answer is an error
	// (absence cannot be claimed from an incomplete read).
	v6, verr := rs.ipv6()
	if verr != nil {
		return nil, fmt.Errorf("无法判定 IPv6 能力: %w", verr)
	}
	families := []int{4}
	if v6 {
		families = append(families, 6)
	}
	var out []string
	for _, ver := range families {
		flag := "-4"
		if ver == 6 {
			flag = "-6"
		}
		if _, err := m.Lookup(Bin(ver)); err != nil {
			// The family's xtables binary is absent: its tables cannot be read,
			// so absence cannot be proven for it.
			return nil, fmt.Errorf("找不到 %s，无法证明内核无残留: %w", Bin(ver), err)
		}
		snap, err := rs.snapshot(ctx, ver)
		if err != nil {
			return nil, fmt.Errorf("%s mangle 表读取失败: %w", Bin(ver), err)
		}
		if own := snap.OwnChains(); len(own) > 0 {
			out = append(out, Bin(ver)+" 残留自有链: "+strings.Join(own, ","))
		}
		for _, chain := range chainList(snap) {
			if strings.HasPrefix(chain, OwnChainPrefix) {
				continue
			}
			for _, rule := range snap.Rules(chain) {
				if t := jumpTarget(rule); isOwnJumpTarget(t) {
					out = append(out, Bin(ver)+" "+chain+" 残留跳转: "+ruleLine(chain, rule))
				}
			}
		}
		rules, err := rs.ipRules(ctx, ver)
		if err != nil {
			return nil, fmt.Errorf("%s %s rule show 失败: %w", Bin(ver), flag, err)
		}
		for _, r := range rules {
			if ruleResemblesOurs(r) {
				out = append(out, Bin(ver)+" 残留 RPDB 规则: "+r.Raw)
			}
		}
		for _, table := range TableCandidates {
			content, err := rs.routeTable(ctx, ver, table)
			if err != nil {
				return nil, fmt.Errorf("%s %s route show table %d 失败: %w", Bin(ver), flag, table, err)
			}
			if content != "" {
				out = append(out, fmt.Sprintf("%s 路由表 %d 仍有条目: %s", Bin(ver), table, strings.ReplaceAll(content, "\n", "; ")))
			}
		}
	}
	// Hybrid mode owns a nat object as well, so the nat table must be proven
	// clean too. It is read only when this manager is configured for hybrid
	// mode (the classic layout never touches nat and must not pay a read for
	// it); an unreadable nat table means absence cannot be claimed.
	if m.hybrid {
		nat, err := rs.nat(ctx)
		if err != nil {
			return nil, fmt.Errorf("iptables nat 表读取失败，无法证明内核无残留: %w", err)
		}
		if own := nat.OwnChains(); len(own) > 0 {
			out = append(out, "iptables nat 残留自有链: "+strings.Join(own, ","))
		}
		for _, chain := range chainList(nat) {
			for _, rule := range nat.Rules(chain) {
				if natRuleTargetsRedirectPort(rule) {
					out = append(out, "iptables nat "+chain+" 残留重定向规则: "+ruleLine(chain, rule))
				}
			}
		}
	}
	return out, nil
}

// ruleResemblesOurs reports whether an RPDB rule references one of our
// candidate tables, priorities or marks. It is a hint for the residue report,
// never a proof of ownership, so such a rule is reported and never deleted.
func ruleResemblesOurs(r IPRule) bool {
	for _, t := range TableCandidates {
		if r.Table == t {
			return true
		}
	}
	if r.HasPref && r.Pref >= PrefMin && r.Pref <= PrefMax {
		return true
	}
	if r.HasMark {
		for _, c := range MarkCandidates {
			if r.FWMark == parseMarkValue(c) {
				return true
			}
		}
	}
	return false
}

// teardown removes every owned object and persists progress after each item so
// an interrupted teardown can resume from the exact remaining ownership.
func (m *Manager) teardown(ctx context.Context, l *Lease, rs *readSet) error {
	p := l.Params()

	fail := func(cause string, detail ...string) error {
		l.State = LeasePartial
		locked := false
		for _, d := range detail {
			if strings.Contains(d, lockMarker) {
				locked = true
			}
		}
		if serr := l.Save(m.leasePath); serr != nil {
			detail = append(detail, "租约保存失败: "+serr.Error())
			return newErr("remove", KindIO, cause+"，且租约进度未能保存", false,
				"人工核对 iptables/ip 输出与租约文件后执行 sb recover", detail...)
		}
		if locked {
			// The lock was still held after -w 5: the teardown stopped at a known
			// step and the lease records the remaining ownership, so this is a
			// retryable unknown rather than damage.
			return newErr("remove", KindUnknown, cause+"（xtables 锁等待超时）", true,
				"netd 正持有 xtables 锁，稍后重试停止接管", detail...)
		}
		return newErr("remove", KindVerify, cause, false, "核对 iptables/ip 输出后执行 sb recover", detail...)
	}
	// forget drops one ownership item after the object was verified gone. The
	// journal write is part of the step: an unwritable lease means the progress
	// cannot be resumed safely, so the teardown stops instead of ignoring it.
	forget := func(key string) error {
		l.Forget(key)
		if serr := l.Save(m.leasePath); serr != nil {
			return newErr("remove", KindIO, "无法保存租约进度，中止撤销", true,
				"检查 run 目录权限后重试", serr.Error())
		}
		return nil
	}

	// 0. Hybrid nat hook first: it is the object that sends traffic to the
	// core, so it is removed before anything it feeds. Only a lease that
	// records hybrid mode owns it, and the rule must still be exactly the one
	// the lease model derives: a foreign redirect into the same port stops the
	// cleanup instead of being deleted.
	if l.Hybrid && l.Owns(natLeaseKey) {
		if err := m.unhookNat(ctx, p, rs); err != nil {
			return fail("撤回 nat 重定向跳转失败", err.Error())
		}
		if err := forget(natLeaseKey); err != nil {
			return err
		}
	}
	// 1. OUTPUT hooks for both families, one journalled jump at a time.
	for _, ver := range []int{4, 6} {
		fam := strconv.Itoa(ver)
		lines := HookOutLines(p)
		keys := []string{fam + "OUTTCP", fam + "OUTUDP"}
		for i, key := range keys {
			if !l.Owns(key) {
				continue
			}
			if err := m.unhookLine(ctx, p, ver, "OUTPUT", lines[i], lines, rs); err != nil {
				return fail("撤回 OUTPUT 跳转失败", err.Error())
			}
			if err := forget(key); err != nil {
				return err
			}
		}
	}
	// 2. PREROUTING hooks.
	for _, ver := range []int{4, 6} {
		key := strconv.Itoa(ver) + "PREHOOK"
		if !l.Owns(key) {
			continue
		}
		if err := m.unhookLine(ctx, p, ver, "PREROUTING", HookPreLine(p), []string{HookPreLine(p)}, rs); err != nil {
			return fail("撤回 PREROUTING 跳转失败", err.Error())
		}
		if err := forget(key); err != nil {
			return err
		}
	}
	// 2a. The IPv4 hybrid tether nat object: the nat PREROUTING entries go
	// first (a chain that is still referenced can never be deleted), then the
	// chain itself, whose content must still be the model derived from the
	// lease. The ownership item is only forgotten once both are gone, so an
	// interrupted teardown stays resumable and idempotent.
	if l.Owns(tetherNatLeaseKey) {
		if err := m.unhookTetherNat(ctx, p, rs); err != nil {
			return fail("撤回共享接管 nat 跳转失败", err.Error())
		}
		if err := m.delNatChain(ctx, l, 4, ChainTetherNat, rs); err != nil {
			return fail("删除共享接管 nat 链失败", err.Error())
		}
		if err := forget(tetherNatLeaseKey); err != nil {
			return err
		}
	}
	// 2b. Tether PREROUTING entries. They are removed before the chain they
	// reference (a chain that is still referenced can never be deleted) and
	// before anything else of the tether object; the ownership item itself is
	// only forgotten once the chain is gone as well, so an interrupted teardown
	// stays resumable.
	for _, ver := range []int{4, 6} {
		if !l.Owns(tetherLeaseKey(ver)) {
			continue
		}
		if err := m.unhookTether(ctx, p, ver, rs); err != nil {
			return fail("撤回共享接管跳转失败", err.Error())
		}
	}
	// 3. RPDB rules.
	for _, ver := range []int{4, 6} {
		key := strconv.Itoa(ver) + "RULE"
		if !l.Owns(key) {
			continue
		}
		if err := m.delIPRule(ctx, l, ver, rs); err != nil {
			return fail("删除 RPDB 规则失败", err.Error())
		}
		if err := forget(key); err != nil {
			return err
		}
	}
	// 4. Routing table entries.
	for _, ver := range []int{4, 6} {
		key := strconv.Itoa(ver) + "ROUTE"
		if !l.Owns(key) {
			continue
		}
		if err := m.delLocalRoute(ctx, l, ver, rs); err != nil {
			return fail("删除本地路由失败", err.Error())
		}
		if err := forget(key); err != nil {
			return err
		}
	}
	// 5. Owned chains. The tether chain goes first: its PREROUTING entries were
	// already removed in step 2b, so nothing references it any more. NSB_UID
	// follows: in uid and exclude scope it is the chain that references NSB_OUT,
	// and a chain that is still referenced can never be deleted, so the referrer
	// has to disappear before its target. NSB_PRE is independent, NSB_OUT last.
	for _, ver := range []int{4, 6} {
		for _, c := range []struct {
			key   string
			chain string
		}{
			{tetherLeaseKey(ver), TetherChain(ver)},
			{strconv.Itoa(ver) + "UID", ChainUID},
			{strconv.Itoa(ver) + "PRE", ChainPre},
			{strconv.Itoa(ver) + "OUT", ChainOut},
		} {
			if !l.Owns(c.key) {
				continue
			}
			if err := m.delChain(ctx, l, ver, c.chain, rs); err != nil {
				return fail("删除自有链失败", err.Error())
			}
			if err := forget(c.key); err != nil {
				return err
			}
		}
	}
	// The caller deletes the lease file once teardown returned nil; an extra
	// save here would be another unverifiable write.
	l.State = LeasePartial
	return nil
}

// hookExpected returns the literal jump rules the manager is allowed to delete
// from a builtin chain, and the own chain they target.
func hookExpected(p Params, hook string) (target string, lines []string) {
	switch hook {
	case "OUTPUT":
		return HookTarget(p), HookOutLines(p)
	default:
		return ChainPre, []string{HookPreLine(p)}
	}
}

// unhookLine removes one exact jump rule the manager inserted. Any other rule
// referencing our chain (a foreign jump) aborts the cleanup instead of being
// deleted, and the removal is verified by a fresh snapshot.
func (m *Manager) unhookLine(ctx context.Context, p Params, ver int, hook, expected string, allowed []string, rs *readSet) error {
	target := HookTarget(p)
	if hook != "OUTPUT" {
		target = ChainPre
	}
	snap, err := rs.snapshot(ctx, ver)
	if err != nil {
		return err
	}
	if !snap.HasChain(hook) {
		return &Error{Stage: "remove", Kind: KindUnknown, Cause: Bin(ver) + " 缺少 " + hook + " 链"}
	}
	allowedSet := map[string]bool{}
	for _, l := range allowed {
		allowedSet[normalizeRule(l)] = true
	}
	wantNorm := normalizeRule(expected)
	removed := false
	for _, rule := range snap.Rules(hook) {
		if jumpTarget(rule) != target {
			continue
		}
		line := normalizeRule(ruleLine(hook, rule))
		if !allowedSet[line] {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "不认识的链引用，停止清理", Detail: []string{line}}
		}
		if line != wantNorm {
			continue
		}
		args := append([]string{"-t", MangleTable, "-D", hook}, rule...)
		if err := m.write(ctx, Bin(ver), args...); err != nil {
			return err
		}
		removed = true
	}
	snap2, err := rs.snapshot(ctx, ver)
	if err != nil {
		return err
	}
	for _, rule := range snap2.Rules(hook) {
		if jumpTarget(rule) == target && normalizeRule(ruleLine(hook, rule)) == wantNorm {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "跳转规则仍然存在", Detail: []string{ruleLine(hook, rule)}}
		}
	}
	_ = removed
	return nil
}

// unhookNat removes the hybrid nat OUTPUT redirect hook the lease owns. The
// rule must match the model derived from the lease; any other redirect into the
// same port is reported as an unknown object and stops the cleanup. The
// deletion is verified by a fresh read of the nat table (the write bumped the
// epoch, so the cached snapshot is gone).
func (m *Manager) unhookNat(ctx context.Context, p Params, rs *readSet) error {
	if NatRule(p, 4) == nil {
		// Nothing to remove: a lease that owns the nat key without a hybrid
		// model cannot be honoured, and guessing would mean deleting a rule of
		// unknown shape.
		return &Error{Stage: "remove", Kind: KindVerify, Cause: "租约缺少混合模式参数，拒绝删除 nat 规则"}
	}
	nat, err := rs.nat(ctx)
	if err != nil {
		return err
	}
	if !nat.HasChain(NatHookChain) {
		return &Error{Stage: "remove", Kind: KindUnknown, Cause: "iptables nat 缺少 " + NatHookChain + " 链"}
	}
	want := normalizeRule(NatHookLine(p, 4))
	var owned [][]string
	for _, rule := range nat.Rules(NatHookChain) {
		if !natRuleTargetsRedirectPort(rule) {
			continue
		}
		line := normalizeRule(ruleLine(NatHookChain, rule))
		if line != want {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "不认识的 nat 重定向规则，停止清理", Detail: []string{line}}
		}
		owned = append(owned, rule)
	}
	for _, rule := range owned {
		args := append([]string{"-t", NatTable, "-D", NatHookChain}, rule...)
		if err := m.write(ctx, Bin(4), args...); err != nil {
			return err
		}
	}
	after, err := rs.nat(ctx)
	if err != nil {
		return err
	}
	for _, rule := range after.Rules(NatHookChain) {
		if natRuleTargetsRedirectPort(rule) {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "nat 重定向规则仍然存在",
				Detail: []string{ruleLine(NatHookChain, rule)}}
		}
	}
	return nil
}

// unhookTether removes every PREROUTING entry that jumps into the tether chain
// of one family. Only the exact entries the lease model derives from the
// recorded interface list may be deleted: any other jump into the chain is a
// foreign reference and stops the cleanup instead of being deleted. The
// removal is verified by a fresh snapshot, and it is idempotent, so a resumed
// teardown (lease partial, entries already gone) completes normally.
func (m *Manager) unhookTether(ctx context.Context, p Params, ver int, rs *readSet) error {
	chain := TetherChain(ver)
	snap, err := rs.snapshot(ctx, ver)
	if err != nil {
		return err
	}
	if !snap.HasChain("PREROUTING") {
		return &Error{Stage: "remove", Kind: KindUnknown, Cause: Bin(ver) + " 缺少 PREROUTING 链"}
	}
	allowed := map[string]bool{}
	lines := HookTetherLines(p, ver)
	for _, line := range lines {
		allowed[normalizeRule(line)] = true
	}
	for _, rule := range snap.Rules("PREROUTING") {
		if jumpTarget(rule) != chain {
			continue
		}
		line := normalizeRule(ruleLine("PREROUTING", rule))
		if !allowed[line] {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "不认识的链引用，停止清理", Detail: []string{line}}
		}
		args := append([]string{"-t", MangleTable, "-D", "PREROUTING"}, rule...)
		if err := m.write(ctx, Bin(ver), args...); err != nil {
			return err
		}
	}
	snap2, err := rs.snapshot(ctx, ver)
	if err != nil {
		return err
	}
	for _, rule := range snap2.Rules("PREROUTING") {
		if jumpTarget(rule) == chain {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "共享接管跳转仍然存在",
				Detail: []string{ruleLine("PREROUTING", rule)}}
		}
	}
	return nil
}

// unhookTetherNat removes every nat PREROUTING entry that jumps into the tether
// nat chain. Only the exact entries the lease model derives from the recorded
// interface list may be deleted: any other jump into the chain is a foreign
// reference and stops the cleanup instead of being deleted. The removal is
// verified by a fresh read of the nat table (a write bumps the epoch, so the
// cached snapshot is gone) and is idempotent, so a resumed teardown with the
// entries already gone completes normally.
func (m *Manager) unhookTetherNat(ctx context.Context, p Params, rs *readSet) error {
	chain := ChainTetherNat
	nat, err := rs.nat(ctx)
	if err != nil {
		return err
	}
	if !nat.HasChain("PREROUTING") {
		return &Error{Stage: "remove", Kind: KindUnknown, Cause: "iptables nat 缺少 PREROUTING 链"}
	}
	allowed := map[string]bool{}
	for _, line := range HookTetherNatLines(p) {
		allowed[normalizeRule(line)] = true
	}
	for _, rule := range nat.Rules("PREROUTING") {
		if jumpTarget(rule) != chain {
			continue
		}
		line := normalizeRule(ruleLine("PREROUTING", rule))
		if !allowed[line] {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "不认识的 nat 链引用，停止清理", Detail: []string{line}}
		}
		args := append([]string{"-t", NatTable, "-D", "PREROUTING"}, rule...)
		if err := m.write(ctx, Bin(4), args...); err != nil {
			return err
		}
	}
	after, err := rs.nat(ctx)
	if err != nil {
		return err
	}
	for _, rule := range after.Rules("PREROUTING") {
		if jumpTarget(rule) == chain {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "共享接管 nat 跳转仍然存在",
				Detail: []string{ruleLine("PREROUTING", rule)}}
		}
	}
	return nil
}

// delNatChain flushes and deletes the owned tether nat chain. Before touching
// it, the chain must be unreferenced and its content provably ours: a strict
// prefix of the model derived from the lease (the residue of a commit that
// failed while appending the rules). A recreated, extended or edited chain, and
// a lease that cannot derive the model at all, are refused instead of flushed —
// no residue claim is ever used to delete an object this code cannot prove it
// wrote.
func (m *Manager) delNatChain(ctx context.Context, l *Lease, ver int, chain string, rs *readSet) error {
	nat, err := rs.nat(ctx)
	if err != nil {
		return err
	}
	if !nat.HasChain(chain) {
		return nil
	}
	// 1. No remaining references to the chain.
	for _, c := range chainList(nat) {
		if c == chain {
			continue
		}
		for _, rule := range nat.Rules(c) {
			if jumpTarget(rule) == chain {
				return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有 nat 链仍被引用", Detail: []string{ruleLine(c, rule)}}
			}
		}
	}
	// 2. Content must be provably ours.
	got := nat.Rules(chain)
	if len(got) == 0 {
		// An empty chain holds no foreign content: the normal residue of a
		// commit that failed right after `-N`.
		return m.dropNatChain(ctx, ver, chain, rs)
	}
	want := TetherNatRules(l.Params())
	if want == nil {
		return &Error{Stage: "remove", Kind: KindVerify, Cause: "租约缺少混合共享接管参数，拒绝清空 nat 链"}
	}
	if len(got) > len(want) {
		return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有 nat 链内容与租约不符，拒绝清空",
			Detail: []string{"iptables nat " + chain + " 含 " + strconv.Itoa(len(got)) + " 条规则，租约只记录 " + strconv.Itoa(len(want)) + " 条"}}
	}
	for i := range got {
		if normalizeRule(strings.Join(got[i], " ")) != normalizeRule(strings.Join(want[i], " ")) {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有 nat 链内容与租约不符，拒绝清空",
				Detail: []string{"第 " + strconv.Itoa(i+1) + " 条: " + strings.Join(got[i], " ")}}
		}
	}
	return m.dropNatChain(ctx, ver, chain, rs)
}

// dropNatChain flushes and deletes an owned nat chain after its content was
// proven to be ours, and verifies with a fresh read that it is gone.
func (m *Manager) dropNatChain(ctx context.Context, ver int, chain string, rs *readSet) error {
	if err := m.write(ctx, Bin(ver), "-t", NatTable, "-F", chain); err != nil {
		return err
	}
	if err := m.write(ctx, Bin(ver), "-t", NatTable, "-X", chain); err != nil {
		return err
	}
	after, err := rs.nat(ctx)
	if err != nil {
		return err
	}
	if after.HasChain(chain) {
		return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有 nat 链删除后仍然存在", Detail: []string{chain}}
	}
	return nil
}

// delIPRule removes the owned RPDB rule and verifies the table is gone.
func (m *Manager) delIPRule(ctx context.Context, l *Lease, ver int, rs *readSet) error {
	flag := "-4"
	if ver == 6 {
		flag = "-6"
	}
	rules, err := rs.ipRules(ctx, ver)
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		return &Error{Stage: "remove", Kind: KindUnknown, Cause: "ip " + flag + " rule show 返回空"}
	}
	mine := false
	for _, r := range rules {
		if r.HasPref && r.Pref == l.Pref && r.Table == l.Table && ruleMatchesMark(l, r) {
			mine = true
			break
		}
	}
	if mine {
		if err := m.write(ctx, "ip", flag, "rule", "del", "fwmark", markSpec(l.Mark), "lookup", strconv.Itoa(l.Table), "pref", strconv.Itoa(l.Pref)); err != nil {
			return err
		}
	}
	after, err := rs.ipRules(ctx, ver)
	if err != nil {
		return err
	}
	for _, r := range after {
		if r.Table == l.Table {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "RPDB 仍引用自有路由表", Detail: []string{r.Raw}}
		}
	}
	return nil
}

// delLocalRoute removes the owned `local <net> dev lo table T` entry only when
// the table contains nothing else.
func (m *Manager) delLocalRoute(ctx context.Context, l *Lease, ver int, rs *readSet) error {
	flag := "-4"
	if ver == 6 {
		flag = "-6"
	}
	table := strconv.Itoa(l.Table)
	content, err := rs.routeTable(ctx, ver, l.Table)
	if err != nil {
		return &Error{Stage: "remove", Kind: KindUnknown, Cause: "路由表查询失败", Detail: []string{err.Error()}}
	}
	if content == "" {
		return nil
	}
	lines := strings.Split(content, "\n")
	if len(lines) != 1 {
		return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有路由表包含多个条目，拒绝删除", Detail: lines}
	}
	line := lines[0]
	if !isOwnLocalRoute(line, ver) {
		return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有路由表条目不是本地回送路由", Detail: []string{line}}
	}
	if err := m.write(ctx, "ip", flag, "route", "del", "local", LocalRoute[ver], "dev", "lo", "table", table); err != nil {
		return err
	}
	content2, err := rs.routeTable(ctx, ver, l.Table)
	if err != nil {
		return &Error{Stage: "remove", Kind: KindUnknown, Cause: "路由表复查失败", Detail: []string{err.Error()}}
	}
	if content2 != "" {
		return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有路由表仍然有条目", Detail: strings.Split(content2, "\n")}
	}
	return nil
}

// isOwnLocalRoute matches "local default dev lo table T" / "local 0.0.0.0/0 dev lo".
func isOwnLocalRoute(line string, ver int) bool {
	f := strings.Fields(line)
	if len(f) < 3 {
		return false
	}
	if f[0] != "local" {
		return false
	}
	dsts := []string{"default", LocalRoute[ver]}
	okDst := false
	for _, d := range dsts {
		if f[1] == d {
			okDst = true
		}
	}
	if !okDst {
		return false
	}
	if f[2] != "dev" || len(f) < 4 || f[3] != "lo" {
		return false
	}
	return true
}

// delChain flushes and deletes one owned user chain. Before touching it the
// chain content is compared with the model derived from the lease: an
// externally recreated or extended chain is never flushed.
func (m *Manager) delChain(ctx context.Context, l *Lease, ver int, chain string, rs *readSet) error {
	snap, err := rs.snapshot(ctx, ver)
	if err != nil {
		return err
	}
	if !snap.HasChain(chain) {
		return nil
	}
	// 1. No remaining references to the chain.
	for _, c := range chainList(snap) {
		if c == chain {
			continue
		}
		for _, rule := range snap.Rules(c) {
			if jumpTarget(rule) == chain {
				return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有链仍被引用", Detail: []string{ruleLine(c, rule)}}
			}
		}
	}
	// 2. Content must be provably ours: either a prefix of what the lease says
	//    we wrote, or (for NSB_OUT only) a content the lease model accepts.
	//    Anything else means the chain was rebuilt or edited by someone else.
	p := l.Params()
	got := snap.Rules(chain)
	// An owned chain that is completely empty holds no foreign content: it is
	// the normal residue of a commit that failed right after `-N`, and it must
	// be removable, otherwise the rollback of such a commit could never
	// complete.
	if len(got) == 0 {
		return m.dropChain(ctx, ver, chain, rs)
	}
	if chain == ChainOut {
		// NSB_OUT is the only chain with a dynamic LAN exception block, so the
		// length of its content is not fixed by the lease:
		//   - an interrupted incremental update inserts the new block before it
		//     deletes the old one, so the chain may hold BOTH blocks and be
		//     longer than the model;
		//   - a commit that failed while appending the fixed rules leaves a
		//     strict prefix of the model, i.e. a shorter chain.
		// Both residues are rollback states this code itself produced. A strict
		// prefix of the exact target model is provably ours (every rule present
		// is one we wrote), so the rollback may drop the chain directly. This
		// holds while committing AND while retrying a partially-failed teardown
		// (LeasePartial): a first rollback that itself hits an xtables lock
		// timeout leaves the same prefix behind with the lease marked partial,
		// and sb stop / sb recover must still be able to finish the job.
		// In every other case the model check has to accept the content: the
		// stable base and tail must match the lease exactly, and every middle
		// rule must be LAN-shaped (which is what makes a mixed old/new LAN block
		// removable).
		if (l.State == LeaseCommitting || l.State == LeasePartial) && isStrictOutPrefix(got, OutRules(p, ver)) {
			return m.dropChain(ctx, ver, chain, rs)
		}
		prefix, lan, suffix := outRulesParts(p, ver)
		if err := chainMatchesModel(got, prefix, lan, suffix); err != nil {
			return err
		}
		return m.dropChain(ctx, ver, chain, rs)
	}
	// NSB_PRE, NSB_UID and the tether chain have no dynamic block: their
	// content must stay a prefix of the lease model and can never be longer
	// than it.
	var want [][]string
	switch chain {
	case ChainPre:
		want = PreRules(p, ver)
	case ChainUID:
		want = UIDRules(p)
	case ChainTether, ChainTether6:
		want = TetherRules(p, ver)
	}
	if len(got) > len(want) {
		return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有链内容与租约不符，拒绝清空",
			Detail: []string{Bin(ver) + " " + chain + " 含 " + strconv.Itoa(len(got)) + " 条规则，租约只记录 " + strconv.Itoa(len(want)) + " 条"}}
	}
	for i := range got {
		if normalizeRule(strings.Join(got[i], " ")) != normalizeRule(strings.Join(want[i], " ")) {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有链内容与租约不符，拒绝清空",
				Detail: []string{"第 " + strconv.Itoa(i+1) + " 条: " + strings.Join(got[i], " ")}}
		}
	}
	return m.dropChain(ctx, ver, chain, rs)
}

// isStrictOutPrefix reports whether got is a strict prefix of want, the exact
// NSB_OUT model derived from the lease: at least one rule, fewer rules than the
// model, and every rule present identical to the model at the same position.
// That is the residue of a commit that failed while appending the fixed rules
// one by one (an xtables lock timeout on the third rule, for example), so every
// rule in the chain is provably one this manager wrote.
func isStrictOutPrefix(got, want [][]string) bool {
	if len(got) == 0 || len(got) >= len(want) {
		return false
	}
	for i := range got {
		if normalizeRule(ruleLine(ChainOut, got[i])) != normalizeRule(ruleLine(ChainOut, want[i])) {
			return false
		}
	}
	return true
}

// dropChain flushes and deletes an owned chain after its content was proven to
// be ours, and verifies with a fresh snapshot that it is gone.
func (m *Manager) dropChain(ctx context.Context, ver int, chain string, rs *readSet) error {
	if err := m.write(ctx, Bin(ver), "-t", MangleTable, "-F", chain); err != nil {
		return err
	}
	if err := m.write(ctx, Bin(ver), "-t", MangleTable, "-X", chain); err != nil {
		return err
	}
	snap2, err := rs.snapshot(ctx, ver)
	if err != nil {
		return err
	}
	if snap2.HasChain(chain) {
		return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有链删除后仍然存在", Detail: []string{chain}}
	}
	return nil
}
