package netrules

import (
	"context"
	"net"
	"strconv"
	"strings"
)

// Apply installs the transparent proxy rules for the requested scope.
//
// Order of operations, in contract order:
//  1. load and validate the existing lease (unparsable → fail, never guess);
//  2. read-only three-state preflight for both families (any unknown answer
//     aborts before the first write, so an existing scheme is never torn down
//     on an unreadable system);
//  3. if the request is already satisfied, do nothing; if only the directly
//     connected LAN subnets changed, rewrite only the LAN exception block;
//  4. otherwise tear down only the objects the old lease owns;
//  5. re-verify the chosen mark/table/pref are free;
//  6. write-ahead the lease, then create owned objects one by one;
//  7. read everything back; any mismatch rolls the increment back.
//
// Besides the classification chains, the scope dispatch chain (NSB_UID in uid
// and exclude scope) and, when the share takeover is enabled and a shared
// interface was detected, the tether chain with its PREROUTING entries are
// created, journalled and read back the same way.
func (m *Manager) Apply(ctx context.Context, scope Scope) error {
	scope = NormalizeScope(scope)
	if scope.Kind == ScopeOff {
		return m.Remove(ctx)
	}
	old, err := LoadLease(m.leasePath)
	if err != nil {
		return newErr("apply", KindUnknown, "旧租约不可解析，拒绝改动网络", false,
			"人工核对 "+m.leasePath+" 与 iptables 链", err.Error())
	}
	if old.IsLegacyUID() {
		return errLegacyUID("apply", old)
	}
	rs := m.newReadSet()
	probe, err := m.probeWith(ctx, old, rs)
	if err != nil {
		return newErr("apply", KindUnknown, "预检读取失败", true, "检查 ip/iptables 权限后重试", err.Error())
	}
	return m.applyWith(ctx, old, probe, rs, scope)
}

// ApplyInspected applies the takeover from a trusted inspection the caller has
// already made. The preflight and the verification of the caller share the
// inspection's read set, so one netlink event never reads the same table twice,
// and every read taken after a write is still fresh (each write bumps the
// epoch, which invalidates the cached reads immediately).
func (m *Manager) ApplyInspected(ctx context.Context, scope Scope, ins *Inspection) error {
	scope = NormalizeScope(scope)
	if scope.Kind == ScopeOff {
		return m.Remove(ctx)
	}
	if ins == nil || ins.Probe == nil || ins.rs == nil {
		return newErr("apply", KindUnknown, "缺少可信预检，拒绝改动网络", true, "重新执行 sb recover")
	}
	if ins.LeaseErr != nil {
		return newErr("apply", KindUnknown, "旧租约不可解析，拒绝改动网络", false,
			"人工核对 "+m.leasePath+" 与 iptables 链", ins.LeaseErr.Error())
	}
	if ins.Lease.IsLegacyUID() {
		return errLegacyUID("apply", ins.Lease)
	}
	return m.applyWith(ctx, ins.Lease, ins.Probe, ins.rs, scope)
}

// errLegacyUID is the refusal for a lease written by the old uid layout. It is
// never retryable: the only safe way forward is to stop the takeover with the
// version that wrote the lease, so that every rule is removed by the code that
// owns its layout, and only then upgrade.
func errLegacyUID(stage string, l *Lease) *Error {
	return newErr(stage, KindUnsupported,
		"检测到旧版分应用租约（旧 UID 规则模型），本版本拒绝接管也不改动其规则", false,
		"请先用旧版本执行停止接管（sb stop / 关闭代理），确认 NSB_OUT 等自有链已清空后再升级启用",
		"lease: "+l.Describe())
}

// applyWith is the shared commit path: the three-state verdict is enforced
// before the first write, an existing lease is only torn down after that
// verdict, and the whole increment is written ahead in the lease journal.
func (m *Manager) applyWith(ctx context.Context, old *Lease, probe *ProbeResult, rs *readSet, scope Scope) error {
	if old.IsLegacyUID() {
		return errLegacyUID("apply", old)
	}
	switch probe.State {
	case "unknown":
		return newErr("apply", KindUnknown, "预检状态未知，未写入任何规则", true,
			"检查 ip/iptables 输出与权限后重试", probe.Unknown...)
	case "conflict":
		return newErr("apply", KindConflict, "资源或内核能力冲突，未写入任何规则", false,
			"处理以下冲突后重试", probe.Conflicts...)
	}
	if probe.Orphan {
		return newErr("apply", KindOrphan, "存在无租约的自有链，拒绝改动", false,
			"人工核对并清理残留链后执行 sb recover", probe.OwnChains...)
	}
	if !probe.Listeners {
		return newErr("apply", KindNoListener, "透明监听未就绪", true,
			"确认核心已启动并监听 "+listenerHint(m.hybrid), "v4/v6 listener missing")
	}

	// Presence alone is not proof: do not redirect to a foreign listener.
	if !m.OwnedReady(probe.V4, probe.V6) {
		return newErr("apply", KindNoListener, "无法核实当前核心的监听归属，未修改接管", true, "检查进程身份与端口")
	}
	// Nothing to write: the lease already describes exactly what was asked for
	// and the live data plane verifies against it.
	if old != nil && old.State == LeaseActive {
		same, lanOnly := matchLeaseIntent(old, probe, scope, m.currentCoreTicks(), m.hybrid, m.tether)
		if same {
			if verr := m.verifyLeaseState(ctx, old, rs); verr == nil {
				return nil
			}
		} else if lanOnly {
			if err := m.verifyLeaseState(ctx, old, rs); err != nil {
				return err
			}
			// Do not fall through to teardown after an incremental read or write failure.
			return m.updateLANExceptions(ctx, old, probe, rs)
		}
	}

	// Preflight passed: only now may the previous scheme be removed. The old
	// lease may cover a family whose tool is currently missing (a dual-stack
	// lease on a device without IPv6): tearing it down would silently skip that
	// family, so the whole increment is refused before the first write instead.
	if old != nil {
		for _, ver := range leaseFamilies(old) {
			if _, lerr := m.Lookup(Bin(ver)); lerr != nil {
				return newErr("apply", KindUnknown,
					"旧租约涉及 "+Bin(ver)+"，找不到该工具，无法安全撤销旧接管", true,
					"恢复系统 iptables 工具后重试", lerr.Error(), "lease: "+old.Describe())
			}
		}
		if err := m.teardown(ctx, old, rs); err != nil {
			return err
		}
		if err := RemoveLease(m.leasePath); err != nil {
			return newErr("apply", KindIO, "无法删除旧租约", true, "检查 run 目录权限", err.Error())
		}
	}

	// Commit-time re-check of the resources about to be written.
	if err := m.verifyResourcesFree(ctx, probe, rs); err != nil {
		return err
	}

	l := &Lease{
		Version: LeaseVersion, Model: LeaseModel, State: LeaseCommitting,
		Mark: probe.Mark, Table: probe.Table, Pref: probe.Pref, Port: TProxyPort,
		V4: probe.V4, V6: probe.V6, Scope: scope, LAN4: probe.LAN4, LAN6: probe.LAN6,
		Hybrid:         m.hybrid,
		CoreStartTicks: m.currentCoreTicks(),
	}
	// Tether takeover is recorded on the lease even when no shared interface was
	// detected: the record then carries an empty list, nothing is created for it
	// and nothing has to be removed, but the operator's intent stays visible in
	// the journal.
	if m.tether {
		l.Tether = true
		l.TetherIfaces = append([]string(nil), probe.TetherIfaces...)
	}
	if err := l.Save(m.leasePath); err != nil {
		return newErr("apply", KindIO, "无法写入租约", true, "检查 run 目录权限", err.Error())
	}
	// The journal save is never ignored: a lease that cannot be written means
	// ownership of what is about to be created cannot be recorded, so the
	// increment is rolled back instead of continuing without evidence.
	save := func() error {
		if serr := l.Save(m.leasePath); serr != nil {
			return newErr("apply", KindIO, "无法保存租约，终止提交", true, "检查 run 目录权限", serr.Error())
		}
		return nil
	}
	rollback := func(cause error) error {
		if terr := m.teardown(ctx, l, m.newReadSet()); terr != nil {
			return newErr("apply", KindIO, "提交失败且回退未完成", false,
				"执行 sb recover 后再核对网络状态", cause.Error(), terr.Error())
		}
		if rerr := RemoveLease(m.leasePath); rerr != nil {
			return newErr("apply", KindIO, "提交失败，回退后租约未能删除", false,
				"人工核对租约文件后执行 sb recover", cause.Error(), rerr.Error())
		}
		if isLockTimeoutErr(cause) {
			// The xtables lock was still held after -w 5: nothing is broken, the
			// increment simply could not be written. Reported as a retryable
			// unknown so the caller retries instead of treating it as damage.
			return newErr("apply", KindUnknown, "xtables 锁等待超时，已回退本次增量", true,
				"网络切换期间 netd 持有 xtables 锁，稍后重试", cause.Error())
		}
		return newErr("apply", KindIO, "提交失败，已回退本次增量", true, "检查 iptables/ip 输出后重试", cause.Error())
	}

	p := l.Params()
	families := leaseFamilies(l)
	for _, ver := range families {
		fam := strconv.Itoa(ver)
		if err := m.write(ctx, Bin(ver), "-t", MangleTable, "-N", ChainOut); err != nil {
			return rollback(err)
		}
		l.Own(fam + "OUT")
		if err := save(); err != nil {
			return rollback(err)
		}
		if err := m.write(ctx, Bin(ver), "-t", MangleTable, "-N", ChainPre); err != nil {
			return rollback(err)
		}
		l.Own(fam + "PRE")
		if err := save(); err != nil {
			return rollback(err)
		}
		// The per-UID dispatch chain only exists in uid scope. It is created and
		// journalled like every other owned object, so a rollback removes it.
		if ManagedUIDs(p) {
			if err := m.write(ctx, Bin(ver), "-t", MangleTable, "-N", ChainUID); err != nil {
				return rollback(err)
			}
			l.Own(fam + "UID")
			if err := save(); err != nil {
				return rollback(err)
			}
		}
		// The tether chain exists only when a shared interface was detected. It
		// is journalled like every other owned object, so a rollback removes it.
		if tetherActive(p, ver) {
			if err := m.write(ctx, Bin(ver), "-t", MangleTable, "-N", TetherChain(ver)); err != nil {
				return rollback(err)
			}
			l.Own(tetherLeaseKey(ver))
			if err := save(); err != nil {
				return rollback(err)
			}
		}
		// The IPv4 hybrid tether path takes TCP over its own nat chain, which
		// is written ahead and journalled exactly like the mangle tether chain:
		// a rollback removes it and an interrupted commit never leaves an
		// unowned nat chain behind.
		if ver == 4 && tetherNatActive(p) {
			if err := m.write(ctx, Bin(4), "-t", NatTable, "-N", ChainTetherNat); err != nil {
				return rollback(err)
			}
			l.Own(tetherNatLeaseKey)
			if err := save(); err != nil {
				return rollback(err)
			}
		}
		for _, r := range PreRules(p, ver) {
			if err := m.write(ctx, Bin(ver), append([]string{"-t", MangleTable, "-A", ChainPre}, r...)...); err != nil {
				return rollback(err)
			}
		}
		for _, r := range UIDRules(p) {
			if err := m.write(ctx, Bin(ver), append([]string{"-t", MangleTable, "-A", ChainUID}, r...)...); err != nil {
				return rollback(err)
			}
		}
		for _, r := range TetherRules(p, ver) {
			if err := m.write(ctx, Bin(ver), append([]string{"-t", MangleTable, "-A", TetherChain(ver)}, r...)...); err != nil {
				return rollback(err)
			}
		}
		// The nat chain rules belong to IPv4 only; they are appended once, with
		// the IPv4 family.
		if ver == 4 {
			for _, r := range TetherNatRules(p) {
				if err := m.write(ctx, Bin(4), append([]string{"-t", NatTable, "-A", ChainTetherNat}, r...)...); err != nil {
					return rollback(err)
				}
			}
		}
		for _, r := range OutRules(p, ver) {
			if err := m.write(ctx, Bin(ver), append([]string{"-t", MangleTable, "-A", ChainOut}, r...)...); err != nil {
				return rollback(err)
			}
		}
		flag := "-4"
		if ver == 6 {
			flag = "-6"
		}
		if err := m.write(ctx, "ip", flag, "route", "add", "local", LocalRoute[ver], "dev", "lo", "table", strconv.Itoa(p.Table)); err != nil {
			return rollback(err)
		}
		l.Own(fam + "ROUTE")
		if err := save(); err != nil {
			return rollback(err)
		}
		if err := m.write(ctx, "ip", flag, "rule", "add", "fwmark", markSpec(p.Mark), "lookup", strconv.Itoa(p.Table), "pref", strconv.Itoa(p.Pref)); err != nil {
			return rollback(err)
		}
		l.Own(fam + "RULE")
		if err := save(); err != nil {
			return rollback(err)
		}
	}
	// Hooks are inserted last: PREROUTING first, then each OUTPUT jump. Every
	// jump is journalled individually right after it succeeds, so a failure on
	// the second OUTPUT insert rolls back the first one as well.
	for _, ver := range families {
		fam := strconv.Itoa(ver)
		for _, cmd := range HookPre(p, ver) {
			if err := m.write(ctx, Bin(ver), cmd...); err != nil {
				return rollback(err)
			}
		}
		l.Own(fam + "PREHOOK")
		if err := save(); err != nil {
			return rollback(err)
		}
		// The tether entries are inserted next to the loopback hook: both exist
		// at the same time and match different input interfaces. They belong to
		// the tether ownership item, which was journalled with the chain.
		for _, cmd := range HookTether(p, ver) {
			if err := m.write(ctx, Bin(ver), cmd...); err != nil {
				return rollback(err)
			}
		}
		// The IPv4 hybrid tether nat entries jump into NSB_TETHER_NAT for TCP
		// only; they belong to the nat ownership item journalled with the chain
		// and are written once, with the IPv4 family.
		if ver == 4 {
			for _, cmd := range HookTetherNat(p) {
				if err := m.write(ctx, Bin(4), cmd...); err != nil {
					return rollback(err)
				}
			}
		}
	}
	for _, ver := range families {
		fam := strconv.Itoa(ver)
		cmds := HookOut(p, ver)
		keys := []string{fam + "OUTTCP", fam + "OUTUDP"}
		for i, cmd := range cmds {
			if err := m.write(ctx, Bin(ver), cmd...); err != nil {
				return rollback(err)
			}
			l.Own(keys[i])
			if err := save(); err != nil {
				return rollback(err)
			}
		}
	}
	// The nat redirect hook is written last: it may only start sending TCP to
	// the core once the classification chain that connmarks those connections
	// is complete. Exactly one rule, journalled on its own, and only for IPv4 in
	// hybrid mode — IPv6 never gets a nat rule.
	for _, cmd := range NatHook(p, 4) {
		if err := m.write(ctx, Bin(4), cmd...); err != nil {
			return rollback(err)
		}
		l.Own(natLeaseKey)
		if err := save(); err != nil {
			return rollback(err)
		}
	}
	if err := m.verifyApplied(ctx, l, rs); err != nil {
		return rollback(err)
	}
	l.State = LeaseActive
	if err := save(); err != nil {
		return rollback(err)
	}
	return nil
}

// matchLeaseIntent reports whether an active lease already describes the
// requested takeover. same means "nothing at all changed"; lanOnly means "only
// the directly connected LAN subnets changed", which can be applied by
// rewriting the dynamic exception block instead of rebuilding everything.
func matchLeaseIntent(l *Lease, probe *ProbeResult, scope Scope, ticks uint64, hybrid, tether bool) (same, lanOnly bool) {
	// A lease written by another rule model is always rebuilt: the live chains
	// must be produced by the model this version verifies against.
	if l.Model != LeaseModel {
		return false, false
	}
	// A lease of the other data plane mode is always rebuilt, never patched:
	// switching the mode changes the rule layout itself (packet mark or not,
	// TPROXY or REDIRECT, one more nat object). The rebuild tears the old
	// layout down through its own lease first, so the upgrade is complete and
	// leaves nothing behind.
	if l.Hybrid != hybrid {
		return false, false
	}
	// Tether takeover is part of the layout as well: enabling, disabling it or
	// a changed shared interface list (a hotspot that came up or went away)
	// rebuilds through the old lease instead of patching a chain whose rules
	// are derived from that list.
	if l.Tether != tether {
		return false, false
	}
	if l.Tether && !equalStrings(l.TetherIfaces, probe.TetherIfaces) {
		return false, false
	}
	if l.Mark != probe.Mark || l.Table != probe.Table || l.Pref != probe.Pref ||
		l.Port != TProxyPort || l.V4 != probe.V4 || l.V6 != probe.V6 {
		return false, false
	}
	if l.Scope.Kind != scope.Kind || !equalInts(l.Scope.UIDs, scope.UIDs) {
		return false, false
	}
	// The recorded core identity is part of the intent: after a core restart
	// the lease has to be re-committed so listener ownership can be verified.
	if l.CoreStartTicks != ticks {
		return false, false
	}
	if equalStrings(l.LAN4, probe.LAN4) && equalStrings(l.LAN6, probe.LAN6) {
		return true, false
	}
	// A LAN change can only be applied by rewriting the dynamic exception block
	// of NSB_OUT. The tether chains derive an exception block from the very same
	// subnets (NSB_TETHER / NSB_TETHER6 in the mangle table and NSB_TETHER_NAT
	// in the nat table), so with an active share takeover the incremental path
	// would leave those chains stale. The whole layout is rebuilt through the
	// old lease instead, which rewrites every chain from the freshly discovered
	// subnets.
	if l.Tether && len(l.TetherIfaces) > 0 {
		return false, false
	}
	return false, true
}

// verifyLeaseState verifies the live data plane against an active lease using
// the caller's read set (so the preflight reads are reused, not repeated).
func (m *Manager) verifyLeaseState(ctx context.Context, l *Lease, rs *readSet) error {
	p := l.Params()
	for _, ver := range leaseFamilies(l) {
		fs := &FamilyStatus{Family: ver}
		m.checkFamily(ctx, l, p, ver, fs, rs)
		if !fs.OK() {
			return &Error{Stage: "apply", Kind: KindVerify, Cause: Bin(ver) + " 既有接管与期望不一致", Detail: fs.Detail}
		}
	}
	return nil
}

// updateLANExceptions rewrites only the dynamic LAN exception block of NSB_OUT
// for the families whose connected subnets changed. The stable base rules, the
// fixed tail, the hooks, the RPDB rule and the routing table are untouched, and
// each deletion is verified to be one of the LAN exception rules the lease
// recorded before anything is removed.
//
// The path is write-ahead and verified in both directions: the live chain must
// match the lease model before the first write, the lease records the new
// subnets before any rule is touched (a failed save aborts with zero writes),
// the new block is inserted at its fixed position before the old one is
// removed (a LAN exception is never absent, so the local network stays
// reachable), and every changed family is read back afterwards. A failed
// read-back restores the lease record and reports the failure instead of
// claiming success. The caller's read set is reused, so the mangle snapshot
// already taken by the preflight is not read twice; the read-back after the
// writes is fresh because every write bumps the epoch.
func (m *Manager) updateLANExceptions(ctx context.Context, l *Lease, probe *ProbeResult, rs *readSet) error {
	oldParams := l.Params()
	newParams := oldParams
	newParams.LAN4, newParams.LAN6 = probe.LAN4, probe.LAN6

	// The tether chains of both tables carry a LAN exception block as well, so
	// this incremental path may only ever run when no tether object exists: a
	// stale tether chain would silently bypass the freshly discovered subnets.
	// matchLeaseIntent already refuses the incremental path in that case; this
	// guard makes the invariant local to the writer as well.
	if tetherRulesAffected(oldParams, newParams) {
		return newErr("apply", KindVerify, "局域网变化涉及共享接管链，需完整重建", true,
			"重新执行 recover 以重建共享接管链")
	}

	type fanOut struct {
		ver              int
		prefix, oldBlock [][]string
		newBlock, suffix [][]string
	}
	var changes []fanOut
	for _, ver := range leaseFamilies(l) {
		prefix, wantLAN, suffix := outRulesParts(newParams, ver)
		_, oldLAN, _ := outRulesParts(oldParams, ver)
		if equalRules(oldLAN, wantLAN) {
			continue
		}
		changes = append(changes, fanOut{ver: ver, prefix: prefix, oldBlock: oldLAN, newBlock: wantLAN, suffix: suffix})
	}
	if len(changes) == 0 {
		// Nothing to rewrite: the lease only has to remember what was observed.
		l.LAN4, l.LAN6 = probe.LAN4, probe.LAN6
		if err := l.Save(m.leasePath); err != nil {
			return newErr("apply", KindIO, "无法更新租约", true, "检查 run 目录权限", err.Error())
		}
		return nil
	}

	// 1. Read-only proof that only the dynamic block differs from the lease.
	for _, c := range changes {
		snap, err := rs.snapshot(ctx, c.ver)
		if err != nil {
			return newErr("apply", KindVerify, "局域网例外增量更新读取失败", true, "重试 recover", err.Error())
		}
		if !snap.HasChain(ChainOut) {
			return newErr("apply", KindVerify, "缺少 "+ChainOut+"，无法增量更新", false, "执行 sb recover")
		}
		if err := matchModelParts(ChainOut, snap.Rules(ChainOut), c.prefix, c.oldBlock, c.suffix); err != nil {
			return newErr("apply", KindVerify, "局域网例外之外的规则已被改动，需完整重建", false,
				"执行 sb recover", err.Error())
		}
	}

	// 2. Write-ahead: record the intended subnets before the first write.
	oldLAN4, oldLAN6 := l.LAN4, l.LAN6
	l.LAN4, l.LAN6 = probe.LAN4, probe.LAN6
	if err := l.Save(m.leasePath); err != nil {
		l.LAN4, l.LAN6 = oldLAN4, oldLAN6
		return newErr("apply", KindIO, "无法保存租约，未改动任何规则", true, "检查 run 目录权限", err.Error())
	}
	fail := func(cause string, detail ...string) error {
		l.LAN4, l.LAN6 = oldLAN4, oldLAN6
		if serr := l.Save(m.leasePath); serr != nil {
			detail = append(detail, "租约回退保存失败: "+serr.Error())
			return newErr("apply", KindIO, cause+"，且租约未能回退", false, "执行 sb recover 后核对网络", detail...)
		}
		return newErr("apply", KindVerify, cause, true, "重试 recover", detail...)
	}

	// 3. Insert the new block at its fixed position, then drop the old entries.
	for _, c := range changes {
		bin := Bin(c.ver)
		for i, r := range c.newBlock {
			args := append([]string{"-t", MangleTable, "-I", ChainOut, strconv.Itoa(len(c.prefix) + 1 + i)}, r...)
			if err := m.write(ctx, bin, args...); err != nil {
				return fail("写入新局域网例外失败", err.Error())
			}
		}
		for _, r := range c.oldBlock {
			args := append([]string{"-t", MangleTable, "-D", ChainOut}, r...)
			if err := m.write(ctx, bin, args...); err != nil {
				return fail("删除旧局域网例外失败", err.Error())
			}
		}
	}

	// 4. Read back every changed family with fresh reads (the writes bumped the
	//    epoch, so the cached snapshots are gone).
	for _, c := range changes {
		snap, err := rs.snapshot(ctx, c.ver)
		if err != nil {
			return fail("局域网例外复查读取失败", err.Error())
		}
		if err := matchModelParts(ChainOut, snap.Rules(ChainOut), c.prefix, c.newBlock, c.suffix); err != nil {
			return fail("局域网例外增量更新后校验失败", err.Error())
		}
	}
	return nil
}

// tetherRulesAffected reports whether the tether objects of the two parameter
// sets differ, i.e. whether a LAN change touched rules outside the NSB_OUT
// exception block. Both parameters are derived from the same lease, only the
// LAN subnet lists differ.
func tetherRulesAffected(oldParams, newParams Params) bool {
	for _, ver := range []int{4, 6} {
		if tetherActive(oldParams, ver) != tetherActive(newParams, ver) {
			return true
		}
		if !equalRules(TetherRules(oldParams, ver), TetherRules(newParams, ver)) {
			return true
		}
	}
	if tetherNatActive(oldParams) != tetherNatActive(newParams) {
		return true
	}
	return !equalRules(TetherNatRules(oldParams), TetherNatRules(newParams))
}

// verifyResourcesFree re-reads the RPDB rules and the chosen routing table
// right before writing, so a concurrent actor cannot collide with us.
func (m *Manager) verifyResourcesFree(ctx context.Context, probe *ProbeResult, rs *readSet) error {
	families := []int{4}
	if probe.V6 {
		families = append(families, 6)
	}
	for _, ver := range families {
		rules, err := rs.ipRules(ctx, ver)
		if err != nil {
			return newErr("apply", KindUnknown, "提交前复核读取 RPDB 失败", true, "重试 recover", err.Error())
		}
		for _, r := range rules {
			if r.HasPref && r.Pref == probe.Pref {
				return newErr("apply", KindConflict, "提交前复核发现 RPDB 优先级被占用", false, "重新执行 sb recover", r.Raw)
			}
			if r.Table == probe.Table {
				return newErr("apply", KindConflict, "提交前复核发现路由表被占用", false, "重新执行 sb recover", r.Raw)
			}
			if r.HasMark && r.FWMask&parseMarkValue(probe.Mark) != 0 {
				return newErr("apply", KindConflict, "提交前复核发现 mark 位被占用", false, "重新执行 sb recover", r.Raw)
			}
		}
		content, err := rs.routeTable(ctx, ver, probe.Table)
		if err != nil {
			return newErr("apply", KindUnknown, "提交前复核读取路由表失败", true, "重试 recover")
		}
		if content != "" {
			return newErr("apply", KindConflict, "提交前复核发现路由表非空", false, "重新执行 sb recover", content)
		}
	}
	return nil
}

// verifyApplied reads back everything the manager wrote.
func (m *Manager) verifyApplied(ctx context.Context, l *Lease, rs *readSet) error {
	p := l.Params()
	for _, ver := range leaseFamilies(l) {
		snap, err := rs.snapshot(ctx, ver)
		if err != nil {
			return err
		}
		for _, c := range ChainModels(p, ver) {
			if !snap.HasChain(c.Chain) {
				return &Error{Stage: "apply", Kind: KindVerify, Cause: Bin(ver) + " 缺少自有链 " + c.Chain}
			}
			got := snap.Rules(c.Chain)
			if len(got) != len(c.Rules) {
				return &Error{Stage: "apply", Kind: KindVerify,
					Cause:  Bin(ver) + " " + c.Chain + " 规则数量不符",
					Detail: []string{"期望 " + strconv.Itoa(len(c.Rules)) + " 条，实际 " + strconv.Itoa(len(got)) + " 条"}}
			}
			for i := range got {
				want := normalizeRule(ruleLine(c.Chain, c.Rules[i]))
				if normalizeRule(ruleLine(c.Chain, got[i])) != want {
					return &Error{Stage: "apply", Kind: KindVerify,
						Cause:  Bin(ver) + " " + c.Chain + " 第 " + strconv.Itoa(i+1) + " 条规则不符",
						Detail: []string{"期望 " + want, "实际 " + normalizeRule(ruleLine(c.Chain, got[i]))}}
				}
			}
		}
		// Hooks: each inserted jump is verified individually.
		for i, line := range HookOutLines(p) {
			if !mangleHasLine(snap, "OUTPUT", line) {
				return &Error{Stage: "apply", Kind: KindVerify,
					Cause:  Bin(ver) + " OUTPUT 跳转缺失",
					Detail: []string{line, "第 " + strconv.Itoa(i+1) + " 条"}}
			}
		}
		if !mangleHasLine(snap, "PREROUTING", HookPreLine(p)) {
			return &Error{Stage: "apply", Kind: KindVerify, Cause: Bin(ver) + " PREROUTING 跳转缺失"}
		}
		// One PREROUTING entry per shared interface, checked individually so a
		// missing interface entry is reported with its own line.
		for _, line := range HookTetherLines(p, ver) {
			if !mangleHasLine(snap, "PREROUTING", line) {
				return &Error{Stage: "apply", Kind: KindVerify,
					Cause:  Bin(ver) + " PREROUTING 共享接管跳转缺失",
					Detail: []string{line}}
			}
		}
		// The hybrid nat hook is read back from the nat table, exactly once.
		if ver == 4 && l.Hybrid {
			nat, nerr := rs.nat(ctx)
			if nerr != nil {
				return &Error{Stage: "apply", Kind: KindVerify, Cause: Bin(ver) + " nat 表读取失败", Detail: []string{nerr.Error()}}
			}
			wantLine := normalizeRule(NatHookLine(p, ver))
			count := 0
			for _, rule := range nat.Rules(NatHookChain) {
				if normalizeRule(ruleLine(NatHookChain, rule)) == wantLine {
					count++
				}
			}
			if count != 1 {
				return &Error{Stage: "apply", Kind: KindVerify,
					Cause:  Bin(ver) + " nat " + NatHookChain + " 重定向跳转数量不符",
					Detail: []string{"期望 1 条，实际 " + strconv.Itoa(count) + " 条"}}
			}
			// The tether nat chain of the IPv4 hybrid path is read back the same
			// way: the chain rule for rule, then one nat PREROUTING entry per
			// shared interface, counted individually.
			if tetherNatActive(p) {
				if !nat.HasChain(ChainTetherNat) {
					return &Error{Stage: "apply", Kind: KindVerify, Cause: Bin(ver) + " nat 缺少链 " + ChainTetherNat}
				}
				got := nat.Rules(ChainTetherNat)
				want := TetherNatRules(p)
				if len(got) != len(want) {
					return &Error{Stage: "apply", Kind: KindVerify,
						Cause:  Bin(ver) + " nat " + ChainTetherNat + " 规则数量不符",
						Detail: []string{"期望 " + strconv.Itoa(len(want)) + " 条，实际 " + strconv.Itoa(len(got)) + " 条"}}
				}
				for i := range got {
					if normalizeRule(ruleLine(ChainTetherNat, got[i])) != normalizeRule(ruleLine(ChainTetherNat, want[i])) {
						return &Error{Stage: "apply", Kind: KindVerify,
							Cause: Bin(ver) + " nat " + ChainTetherNat + " 第 " + strconv.Itoa(i+1) + " 条规则不符",
							Detail: []string{"期望 " + normalizeRule(ruleLine(ChainTetherNat, want[i])),
								"实际 " + normalizeRule(ruleLine(ChainTetherNat, got[i]))}}
					}
				}
				for _, line := range HookTetherNatLines(p) {
					n := 0
					for _, rule := range nat.Rules("PREROUTING") {
						if normalizeRule(ruleLine("PREROUTING", rule)) == normalizeRule(line) {
							n++
						}
					}
					if n != 1 {
						return &Error{Stage: "apply", Kind: KindVerify,
							Cause:  Bin(ver) + " nat PREROUTING 共享接管跳转数量不符",
							Detail: []string{line, "期望 1 条，实际 " + strconv.Itoa(n) + " 条"}}
					}
				}
			}
		}
		// RPDB rule: value, mask, pref and table.
		rules, err := rs.ipRules(ctx, ver)
		if err != nil {
			return err
		}
		foundRule := false
		for _, r := range rules {
			if r.HasPref && r.Pref == l.Pref && r.Table == l.Table && ruleMatchesMark(l, r) {
				foundRule = true
			}
		}
		if !foundRule {
			return &Error{Stage: "apply", Kind: KindVerify, Cause: Bin(ver) + " RPDB 规则缺失"}
		}
		content, err := rs.routeTable(ctx, ver, l.Table)
		if err != nil {
			return &Error{Stage: "apply", Kind: KindVerify, Cause: Bin(ver) + " 本地路由查询失败"}
		}
		routeOK := false
		for _, line := range nonEmptyLines(content) {
			if isOwnLocalRoute(line, ver) {
				routeOK = true
			}
		}
		if !routeOK {
			return &Error{Stage: "apply", Kind: KindVerify, Cause: Bin(ver) + " 本地回送路由缺失"}
		}
	}
	return nil
}

// listenerHint names the sockets the core must be listening on for a mode, for
// the operator-facing hint of the listener error.
func listenerHint(hybrid bool) string {
	w4 := listenerWantFor(4, hybrid)
	w6 := listenerWantFor(6, hybrid)
	return "TCP " + strconv.Itoa(w4.TCPPort) + "/UDP " + strconv.Itoa(w4.UDPPort) + "（IPv4）与 TCP " +
		strconv.Itoa(w6.TCPPort) + "/UDP " + strconv.Itoa(w6.UDPPort) + "（IPv6）"
}

// matchModelParts verifies a chain against an explicit model: the stable prefix
// and suffix must match exactly, rule for rule, while the middle block may be
// any set of LAN exception rules (`-d <cidr> -j RETURN`). It is used for the
// incremental LAN update, where the block is expected to be mid-change.
func matchModelParts(chain string, got, prefix, lan, suffix [][]string) error {
	want := make([][]string, 0, len(prefix)+len(lan)+len(suffix))
	want = append(want, prefix...)
	want = append(want, lan...)
	want = append(want, suffix...)
	if len(got) != len(want) {
		return &Error{Stage: "apply", Kind: KindVerify, Cause: chain + " 规则数量不符",
			Detail: []string{"期望 " + strconv.Itoa(len(want)) + " 条，实际 " + strconv.Itoa(len(got)) + " 条"}}
	}
	// Prefix and suffix must be identical in content and position.
	for i := range prefix {
		if normalizeRule(ruleLine(chain, got[i])) != normalizeRule(ruleLine(chain, prefix[i])) {
			return &Error{Stage: "apply", Kind: KindVerify, Cause: chain + " 基础规则被改动",
				Detail: []string{"第 " + strconv.Itoa(i+1) + " 条"}}
		}
	}
	off := len(prefix)
	for i := range lan {
		if normalizeRule(ruleLine(chain, got[off+i])) != normalizeRule(ruleLine(chain, lan[i])) {
			return &Error{Stage: "apply", Kind: KindVerify, Cause: chain + " 局域网例外块与租约不符",
				Detail: []string{"第 " + strconv.Itoa(off+i+1) + " 条: " + normalizeRule(ruleLine(chain, got[off+i]))}}
		}
	}
	off = len(prefix) + len(lan)
	for i := range suffix {
		if normalizeRule(ruleLine(chain, got[off+i])) != normalizeRule(ruleLine(chain, suffix[i])) {
			return &Error{Stage: "apply", Kind: KindVerify, Cause: chain + " 尾部规则被改动",
				Detail: []string{"第 " + strconv.Itoa(off+i+1) + " 条"}}
		}
	}
	return nil
}

// chainMatchesModel is the teardown-side check of NSB_OUT: the stable base and
// tail must match the lease exactly, while the dynamic LAN block may hold any
// LAN-shaped exception rules (an interrupted incremental update can leave a
// mixed set). Only LAN-shaped rules are tolerated, everything else is foreign.
func chainMatchesModel(got [][]string, prefix, lan, suffix [][]string) error {
	if len(got) < len(prefix)+len(suffix) {
		return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有链内容与租约不符，拒绝清空"}
	}
	for i := range prefix {
		if normalizeRule(ruleLine(ChainOut, got[i])) != normalizeRule(ruleLine(ChainOut, prefix[i])) {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有链内容与租约不符，拒绝清空",
				Detail: []string{"基础规则第 " + strconv.Itoa(i+1) + " 条: " + strings.Join(got[i], " ")}}
		}
	}
	tailStart := len(got) - len(suffix)
	for i := range suffix {
		if normalizeRule(ruleLine(ChainOut, got[tailStart+i])) != normalizeRule(ruleLine(ChainOut, suffix[i])) {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有链内容与租约不符，拒绝清空",
				Detail: []string{"尾部规则第 " + strconv.Itoa(i+1) + " 条: " + strings.Join(got[tailStart+i], " ")}}
		}
	}
	for _, rule := range got[len(prefix):tailStart] {
		if !isLANExceptionRule(rule) {
			return &Error{Stage: "remove", Kind: KindVerify, Cause: "自有链内容与租约不符，拒绝清空",
				Detail: []string{"非局域网例外规则: " + strings.Join(rule, " ")}}
		}
	}
	return nil
}

// isLANExceptionRule reports whether a rule is a `-d <cidr> -j RETURN` entry,
// the only shape the dynamic LAN exception block of NSB_OUT may contain.
func isLANExceptionRule(rule []string) bool {
	if len(rule) != 4 || rule[0] != "-d" || rule[2] != "-j" || rule[3] != "RETURN" {
		return false
	}
	if _, _, err := net.ParseCIDR(rule[1]); err != nil {
		return false
	}
	return true
}

// mangleHasLine reports whether a builtin chain contains a rule semantically
// equal to the given literal "-A CHAIN ..." line.
func mangleHasLine(snap *Mangle, chain, line string) bool {
	want := normalizeRule(line)
	for _, rule := range snap.Rules(chain) {
		if normalizeRule(ruleLine(chain, rule)) == want {
			return true
		}
	}
	return false
}

// equalInts compares two int slices element by element.
func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// equalStrings compares two string slices element by element.
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// equalRules compares two rule lists by their canonical text.
func equalRules(a, b [][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if normalizeRule("-A X "+strings.Join(a[i], " ")) != normalizeRule("-A X "+strings.Join(b[i], " ")) {
			return false
		}
	}
	return true
}
