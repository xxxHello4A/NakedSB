package netrules

import (
	"context"
	"strconv"
	"strings"
)

// Problem labels reported per family (missing / damaged / conflict / unknown).
const (
	ProblemMissing  = "missing"
	ProblemDamaged  = "damaged"
	ProblemConflict = "conflict"
	ProblemUnknown  = "unknown"
	// ProblemLegacy marks a lease written by the retired uid rule layout: it is
	// readable, but this version neither verifies nor touches its objects.
	ProblemLegacy = "legacy"
)

// FamilyStatus is the verified state of one address family.
type FamilyStatus struct {
	Family   int  `json:"family"`
	Snapshot bool `json:"snapshot"`
	Chains   bool `json:"chains"`
	Rules    bool `json:"rules"`
	Scope    bool `json:"scope"`
	Hooks    bool `json:"hooks"`
	// Nat is the verified state of the hybrid nat OUTPUT redirect hook. It is
	// true for every family and mode that has no nat object to own (IPv6 always,
	// IPv4 in the classic mode), so OK() can require it unconditionally.
	Nat bool `json:"nat"`
	// Tether is the verified state of the hotspot / USB share takeover of this
	// family: the tether chain with its exception block and one PREROUTING entry
	// per shared interface. It is true for every family and lease that has no
	// tether object to own, so OK() can require it unconditionally.
	Tether bool `json:"tether"`
	// TetherNat is the verified state of the IPv4 hybrid tether nat object: the
	// NSB_TETHER_NAT chain with its exact rules and one nat PREROUTING entry
	// per shared interface. Like Nat and Tether it is true for every family and
	// lease that has no such object to own, so OK() can require it
	// unconditionally.
	TetherNat bool `json:"tether_nat"`
	RPDB      bool `json:"rpdb"`
	Route     bool `json:"route"`
	// Exclusive is the coexistence verdict: the resources this family's lease
	// actually uses (its mark bit, RPDB priority and routing table, and the
	// transparent port and nat hook) are not claimed by any other module. It is
	// independent of the shape of our own objects: another module can add a
	// rule that shares the mark bit without touching a single rule of ours.
	Exclusive bool           `json:"exclusive"`
	Listener  listenerReport `json:"listener"`
	Problem   string         `json:"problem,omitempty"`
	Detail    []string       `json:"detail,omitempty"`
}

// OK reports whether every object of this family is present and intact,
// including the ownership of the transparent listener.
func (f FamilyStatus) OK() bool {
	return f.Snapshot && f.Chains && f.Rules && f.Scope && f.Hooks && f.Nat && f.Tether && f.TetherNat && f.RPDB && f.Route && f.Exclusive && f.Listener.OK()
}

// Status is the full data plane verification result.
type Status struct {
	State string `json:"state"` // up | down | partial | orphan | unknown
	Lease string `json:"lease"` // absent | active | committing | partial | unparsable
	Scope string `json:"scope,omitempty"`
	Mark  string `json:"mark,omitempty"`
	Table int    `json:"table,omitempty"`
	Pref  int    `json:"pref,omitempty"`
	// Tether and TetherIfaces report the share takeover recorded on the lease.
	Tether       bool         `json:"tether,omitempty"`
	TetherIfaces []string     `json:"tether_ifaces,omitempty"`
	V4           FamilyStatus `json:"v4"`
	V6           FamilyStatus `json:"v6"`
	Problem      string       `json:"problem,omitempty"`
	Detail       []string     `json:"detail,omitempty"`
	// Warnings are informational notes about the verified takeover that do not
	// change its verdict (today: the shared-DNS limitation of uid scope).
	Warnings []string `json:"warnings,omitempty"`
}

// Up reports a fully verified takeover.
func (s *Status) Up() bool { return s.State == "up" }

// Status verifies the data plane against the lease and the expected model.
// Nothing is modified: this is a pure read-back. All reads of one call share a
// single read set, so the same table is never read twice and two snapshots of
// the same table are never mixed.
func (m *Manager) Status(ctx context.Context) (*Status, error) {
	rs := m.newReadSet()
	l, err := LoadLease(m.leasePath)
	return m.statusWith(ctx, rs, l, err)
}

// statusWith is the shared implementation over an existing read set and an
// already loaded lease, so a caller that made its preflight in the same pass
// (Inspect) does not read the same tables twice.
func (m *Manager) statusWith(ctx context.Context, rs *readSet, l *Lease, err error) (*Status, error) {
	st := &Status{Lease: "absent", State: "down"}
	// Without a lease there is nothing to coexist with, so the exclusivity
	// verdict starts out true and is only ever lowered by a lease verification.
	st.V4 = FamilyStatus{Family: 4, Exclusive: true}
	st.V6 = FamilyStatus{Family: 6, Exclusive: true}

	if err != nil {
		st.State = "unknown"
		st.Lease = "unparsable"
		st.Problem = ProblemUnknown
		st.Detail = []string{err.Error()}
		return st, nil
	}
	if l == nil {
		// No lease: any NSB_ chain is an unowned residue. The families to check
		// come from stack.IPv6: a device without IPv6 is never asked for a tool
		// it may not have, and an undecidable answer keeps the verdict unknown
		// because absence cannot be claimed from an incomplete read.
		v6, v6err := rs.ipv6()
		families := []int{4}
		switch {
		case v6err != nil:
			st.V6.Problem = ProblemUnknown
			st.V6.Detail = append(st.V6.Detail, "无法判定 IPv6 能力，未核验 IPv6 残留: "+v6err.Error())
			st.Detail = append(st.Detail, "无法判定 IPv6 能力: "+v6err.Error())
		case v6:
			families = append(families, 6)
		default:
			st.V6.Detail = append(st.V6.Detail, "设备无 IPv6 协议栈，未核验 IPv6 残留")
		}
		for _, ver := range families {
			fs := &st.V4
			if ver == 6 {
				fs = &st.V6
			}
			snap, err := rs.snapshot(ctx, ver)
			if err != nil {
				fs.Snapshot = false
				fs.Problem = ProblemUnknown
				fs.Detail = append(fs.Detail, "mangle 表读取失败: "+err.Error())
				st.Detail = append(st.Detail, err.Error())
				continue
			}
			fs.Snapshot = true
			if len(snap.OwnChains()) > 0 {
				st.State = "orphan"
				st.Problem = ProblemConflict
				st.Detail = append(st.Detail, Bin(ver)+" 存在无租约的自有链: "+strings.Join(snap.OwnChains(), ","))
				fs.Problem = ProblemConflict
				fs.Detail = append(fs.Detail, "无租约自有链")
			}
		}
		// Hybrid mode also owns a nat object: without a lease a redirect into
		// our port is an unowned residue, exactly like a leftover NSB_ chain.
		// The nat table is only read when hybrid mode is configured, so the
		// classic layout keeps its read budget and its verdict unchanged.
		if m.hybrid {
			nat, nerr := rs.nat(ctx)
			if nerr != nil {
				st.State = "unknown"
				st.Problem = ProblemUnknown
				st.Detail = append(st.Detail, "iptables nat 表读取失败: "+nerr.Error())
				st.V4.Problem = firstProblem(st.V4.Problem, ProblemUnknown)
				st.V4.Detail = append(st.V4.Detail, "nat 表读取失败: "+nerr.Error())
			} else {
				for _, chain := range chainList(nat) {
					for _, rule := range nat.Rules(chain) {
						if !natRuleTargetsRedirectPort(rule) {
							continue
						}
						st.State = "orphan"
						st.Problem = ProblemConflict
						st.V4.Problem = firstProblem(st.V4.Problem, ProblemConflict)
						msg := "无租约但 nat " + chain + " 存在重定向规则: " + ruleLine(chain, rule)
						st.Detail = append(st.Detail, msg)
						st.V4.Detail = append(st.V4.Detail, msg)
					}
				}
			}
		}
		// Listeners alone do not make the data plane up.
		st.V4.Listener = rs.listenerReport(4, 0, m.hybrid)
		if v6err == nil && v6 {
			st.V6.Listener = rs.listenerReport(6, 0, m.hybrid)
		}
		if st.State == "down" && (st.V4.Problem == ProblemUnknown || st.V6.Problem == ProblemUnknown) {
			st.State = "unknown"
			st.Problem = ProblemUnknown
		}
		return st, nil
	}
	st.Lease = l.State
	st.Scope = l.Scope.String()
	st.Mark = l.Mark
	st.Table = l.Table
	st.Pref = l.Pref
	st.Tether = l.Tether
	st.TetherIfaces = append([]string(nil), l.TetherIfaces...)
	if l.Scope.Kind == ScopeUID {
		// The shared resolver carries no reliable app identity, so uid scope
		// deliberately leaves it direct; the note tells the operator why the
		// selected apps' DNS is not taken over by FakeIP.
		st.Warnings = append(st.Warnings, WarnSharedDNSUID)
	}
	if l.IsLegacyUID() {
		// The old uid layout: readable, reported, never touched. Verifying it
		// against the new model would only produce noise, and rewriting it
		// would mean deleting rules whose layout this version does not own.
		st.State = "partial"
		st.Problem = ProblemLegacy
		st.Detail = append(st.Detail,
			"旧版分应用租约（旧 UID 规则模型），本版本不接管也不改动其规则: "+l.Describe(),
			"请先用旧版本执行停止接管（sb stop / 关闭代理），确认自有链已清空后再升级启用")
		return st, nil
	}

	p := l.Params()
	families := leaseFamilies(l)
	healthy := true
	for _, ver := range families {
		fs := &st.V4
		if ver == 6 {
			fs = &st.V6
		}
		m.checkFamily(ctx, l, p, ver, fs, rs)
		if !fs.OK() {
			healthy = false
			if st.Problem == "" {
				st.Problem = fs.Problem
			}
			st.Detail = append(st.Detail, fs.Detail...)
		}
	}
	if !l.V4 {
		st.V4.Problem = ProblemUnknown
		st.V4.Detail = append(st.V4.Detail, "租约未启用 IPv4")
		healthy = false
	}
	if !l.V6 {
		// The lease takes over IPv4 only. Whether the device has IPv6 at all is
		// a stack question; when it has none, the IPv6 proc tables are not
		// consulted so a missing /proc/net/tcp6 is not mistaken for damage.
		v6, verr := rs.ipv6()
		switch {
		case verr != nil:
			healthy = false
			st.Problem = ProblemUnknown
			st.V6.Problem = ProblemUnknown
			st.V6.Detail = append(st.V6.Detail, "IPv6 未启用（能力探测失败: "+verr.Error()+"）")
		case v6:
			healthy = false
			st.Problem = ProblemMissing
			st.V6.Problem = ProblemMissing
			st.V6.Listener = rs.listenerReport(6, l.CoreStartTicks, l.Hybrid)
			st.V6.Detail = append(st.V6.Detail, "IPv6 未启用")
		default:
			st.V6.Detail = append(st.V6.Detail, "IPv6 未启用（设备无 IPv6 协议栈）")
		}
	}
	if healthy && len(l.Owned) > 0 && l.State == LeaseActive {
		st.State = "up"
		return st, nil
	}
	if st.Problem == "" {
		st.Problem = ProblemDamaged
	}
	st.State = "partial"
	return st, nil
}

// leaseFamilies lists the address families a lease takes over.
func leaseFamilies(l *Lease) []int {
	families := []int{4}
	if l.V6 {
		families = append(families, 6)
	}
	return families
}

// checkFamily compares the live objects with the model generated from the
// lease: chains and their exact rules in order, the takeover scope, the entry
// count and order of the hooks, the RPDB rule (fwmark value AND mask, pref and
// table), the routing table content and the ownership of the listener.
func (m *Manager) checkFamily(ctx context.Context, l *Lease, p Params, ver int, fs *FamilyStatus, rs *readSet) {
	// No nat object is expected unless the lease records hybrid mode for IPv4,
	// so the nat hook starts as "not applicable" and is downgraded below when it
	// is missing or wrong. Exclusivity starts out true as well: it is only
	// lowered when another module is found sharing a resource of this lease.
	fs.Nat = true
	// No tether object is expected unless the lease records the share takeover
	// for this family, so it starts as "not applicable" and is downgraded below
	// when the chain or one of its hooks is missing or wrong.
	fs.Tether = true
	// The same holds for the nat tether object of the IPv4 hybrid path: it is
	// only expected when the lease derives it (hybrid mode, share takeover on,
	// at least one shared interface), and it is verified in the nat block below.
	fs.TetherNat = true
	fs.Exclusive = true
	snap, err := rs.snapshot(ctx, ver)
	if err != nil {
		fs.Problem = ProblemUnknown
		fs.Detail = append(fs.Detail, Bin(ver)+" mangle 表读取失败: "+err.Error())
		return
	}
	fs.Snapshot = true

	// Chains and their exact contents, rule order included. The model list
	// carries NSB_UID in uid scope, so the dispatch chain is verified exactly
	// like the other two chains.
	chainsOK := true
	chainsPresent := true
	for _, c := range ChainModels(p, ver) {
		tetherChain := c.Chain == TetherChain(ver)
		if !snap.HasChain(c.Chain) {
			chainsOK = false
			chainsPresent = false
			if tetherChain {
				fs.Tether = false
			}
			fs.Problem = firstProblem(fs.Problem, ProblemMissing)
			fs.Detail = append(fs.Detail, Bin(ver)+" 缺少链 "+c.Chain)
			continue
		}
		got := snap.Rules(c.Chain)
		if len(got) != len(c.Rules) {
			chainsOK = false
			if tetherChain {
				fs.Tether = false
			}
			fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
			fs.Detail = append(fs.Detail, Bin(ver)+" "+c.Chain+" 规则数量 "+strconv.Itoa(len(got))+"，期望 "+strconv.Itoa(len(c.Rules)))
			continue
		}
		for i := range got {
			want := normalizeRule(ruleLine(c.Chain, c.Rules[i]))
			if normalizeRule(ruleLine(c.Chain, got[i])) != want {
				chainsOK = false
				if tetherChain {
					fs.Tether = false
				}
				fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
				fs.Detail = append(fs.Detail, Bin(ver)+" "+c.Chain+" 第 "+strconv.Itoa(i+1)+" 条规则被修改: "+normalizeRule(ruleLine(c.Chain, got[i])))
				break
			}
		}
	}
	fs.Chains = chainsPresent
	fs.Rules = chainsOK && fs.Chains

	// Takeover scope: the dispatch chain must match the lease scope exactly
	// (one positive jump per managed UID, same order, final RETURN), and the
	// retired negated-owner shape must not appear anywhere.
	fs.Scope = scopeVerified(snap, p, ver)
	if !fs.Scope {
		fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
		fs.Detail = append(fs.Detail, Bin(ver)+" "+ChainOut+" 接管范围与租约不符")
	}

	// Hooks: exact entry count, no unknown jump, canonical order.
	fs.Hooks = true
	live := HookOutLines(p)
	// HookOut inserts udp last at position 1, so the live order is udp, tcp.
	wantOrder := []string{normalizeRule(live[1]), normalizeRule(live[0])}
	var jumps []string
	unknownOut := false
	for _, rule := range snap.Rules("OUTPUT") {
		target := jumpTarget(rule)
		if !isOwnJumpTarget(target) {
			continue
		}
		line := normalizeRule(ruleLine("OUTPUT", rule))
		switch line {
		case wantOrder[0], wantOrder[1]:
			jumps = append(jumps, line)
		default:
			unknownOut = true
			fs.Problem = firstProblem(fs.Problem, ProblemConflict)
			fs.Detail = append(fs.Detail, Bin(ver)+" OUTPUT 出现未知跳转: "+line)
		}
	}
	if unknownOut {
		// A foreign jump into our chain is never "healthy": the family can no
		// longer be reported up, even when every other object checks out.
		fs.Hooks = false
	}
	switch {
	case len(jumps) < len(wantOrder):
		fs.Hooks = false
		fs.Problem = firstProblem(fs.Problem, ProblemMissing)
		fs.Detail = append(fs.Detail, Bin(ver)+" OUTPUT 跳转不完整（"+strconv.Itoa(len(jumps))+" 条，期望 "+strconv.Itoa(len(wantOrder))+" 条）")
	case len(jumps) > len(wantOrder):
		fs.Hooks = false
		fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
		fs.Detail = append(fs.Detail, Bin(ver)+" OUTPUT 跳转数量异常（"+strconv.Itoa(len(jumps))+" 条）")
	case jumps[0] != wantOrder[0] || jumps[1] != wantOrder[1]:
		fs.Hooks = false
		fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
		fs.Detail = append(fs.Detail, Bin(ver)+" OUTPUT 跳转顺序异常")
	}
	// PREROUTING: exactly one loopback entry into NSB_PRE plus, when the lease
	// records the share takeover, exactly one entry per shared interface into
	// the tether chain. Every entry is counted individually, and any other jump
	// into one of our own chains is a foreign reference (a conflict).
	preWant := append([]string{normalizeRule(HookPreLine(p))}, normalizeTetherHookLines(p, ver)...)
	preCounts := make([]int, len(preWant))
	unknownPre := false
	for _, rule := range snap.Rules("PREROUTING") {
		target := jumpTarget(rule)
		if !isOwnJumpTarget(target) {
			continue
		}
		line := normalizeRule(ruleLine("PREROUTING", rule))
		idx := -1
		for i, want := range preWant {
			if want == line {
				idx = i
				break
			}
		}
		if idx < 0 {
			unknownPre = true
			fs.Problem = firstProblem(fs.Problem, ProblemConflict)
			fs.Detail = append(fs.Detail, Bin(ver)+" PREROUTING 出现未知跳转: "+line)
			if target == TetherChain(ver) {
				fs.Tether = false
			}
			continue
		}
		preCounts[idx]++
	}
	if unknownPre {
		fs.Hooks = false
	}
	switch {
	case preCounts[0] == 0:
		fs.Hooks = false
		fs.Problem = firstProblem(fs.Problem, ProblemMissing)
		fs.Detail = append(fs.Detail, Bin(ver)+" PREROUTING 跳转缺失")
	case preCounts[0] > 1:
		fs.Hooks = false
		fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
		fs.Detail = append(fs.Detail, Bin(ver)+" PREROUTING 跳转数量异常（"+strconv.Itoa(preCounts[0])+" 条）")
	}
	for i, line := range preWant[1:] {
		switch preCounts[i+1] {
		case 1:
		case 0:
			fs.Hooks = false
			fs.Tether = false
			fs.Problem = firstProblem(fs.Problem, ProblemMissing)
			fs.Detail = append(fs.Detail, Bin(ver)+" PREROUTING 共享接管跳转缺失: "+line)
		default:
			fs.Hooks = false
			fs.Tether = false
			fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
			fs.Detail = append(fs.Detail, Bin(ver)+" PREROUTING 共享接管跳转数量异常（"+strconv.Itoa(preCounts[i+1])+" 条）: "+line)
		}
	}

	// RPDB rule: fwmark value AND mask, pref and table must all match.
	rules, err := rs.ipRules(ctx, ver)
	if err != nil {
		fs.Problem = firstProblem(fs.Problem, ProblemUnknown)
		fs.Detail = append(fs.Detail, Bin(ver)+" RPDB 读取失败: "+err.Error())
	} else {
		var matching, drifted []IPRule
		for _, r := range rules {
			if !r.HasPref || r.Pref != l.Pref || r.Table != l.Table {
				continue
			}
			if ruleMatchesMark(l, r) {
				matching = append(matching, r)
			} else {
				drifted = append(drifted, r)
			}
		}
		switch {
		case len(matching) == 1 && len(drifted) == 0:
			fs.RPDB = true
		case len(matching) >= 1 || len(drifted) >= 1:
			fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
			fs.Detail = append(fs.Detail, Bin(ver)+" "+markDriftDetail(l, matching, drifted))
		default:
			fs.Problem = firstProblem(fs.Problem, ProblemMissing)
			fs.Detail = append(fs.Detail, Bin(ver)+" RPDB 规则缺失")
		}
	}

	// Local route: exactly one local回送 entry in our own table, nothing else.
	content, err := rs.routeTable(ctx, ver, l.Table)
	if err != nil {
		fs.Problem = firstProblem(fs.Problem, ProblemUnknown)
		fs.Detail = append(fs.Detail, Bin(ver)+" 路由表读取失败")
	} else {
		lines := nonEmptyLines(content)
		switch {
		case len(lines) == 0:
			fs.Problem = firstProblem(fs.Problem, ProblemMissing)
			fs.Detail = append(fs.Detail, Bin(ver)+" 本地回送路由缺失")
		case len(lines) > 1:
			fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
			fs.Detail = append(fs.Detail, Bin(ver)+" 自有路由表条目数量异常: "+strconv.Itoa(len(lines)))
		case !isOwnLocalRoute(lines[0], ver):
			fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
			fs.Detail = append(fs.Detail, Bin(ver)+" 自有路由表条目不是本地回送路由: "+lines[0])
		default:
			fs.Route = true
		}
	}

	// Hybrid mode owns exactly one nat object: the IPv4 OUTPUT REDIRECT hook.
	// It must be present exactly once and be the rule the lease model derives;
	// a duplicate or an edited rule is damage, and a foreign redirect into the
	// same port is a conflict. IPv6 and the classic mode have no nat object.
	if ver == 4 && l.Hybrid {
		fs.Nat = false
		nat, nerr := rs.nat(ctx)
		switch {
		case nerr != nil:
			fs.Problem = firstProblem(fs.Problem, ProblemUnknown)
			fs.Detail = append(fs.Detail, Bin(ver)+" nat 表读取失败: "+nerr.Error())
			// The tether nat object lives in the same table: an unreadable nat
			// table also means it cannot be verified.
			if tetherNatActive(p) {
				fs.TetherNat = false
				fs.Detail = append(fs.Detail, Bin(ver)+" nat 表无法读取，未核验 "+ChainTetherNat)
			}
		default:
			wantLine := normalizeRule(NatHookLine(p, 4))
			count := 0
			foreign := false
			for _, rule := range nat.Rules(NatHookChain) {
				line := normalizeRule(ruleLine(NatHookChain, rule))
				if line == wantLine {
					count++
					continue
				}
				if natRuleTargetsRedirectPort(rule) {
					// Another redirect into our port competes with ours: the
					// family can no longer be reported healthy, even when our
					// own rule is still there.
					foreign = true
					fs.Problem = firstProblem(fs.Problem, ProblemConflict)
					fs.Detail = append(fs.Detail, Bin(ver)+" nat "+NatHookChain+" 出现其它 REDIRECT 规则: "+line)
				}
			}
			switch {
			case count == 1 && !foreign:
				fs.Nat = true
			case count == 0:
				fs.Problem = firstProblem(fs.Problem, ProblemMissing)
				fs.Detail = append(fs.Detail, Bin(ver)+" nat "+NatHookChain+" 重定向跳转缺失")
			case count > 1:
				fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
				fs.Detail = append(fs.Detail, Bin(ver)+" nat "+NatHookChain+" 重定向跳转重复（"+strconv.Itoa(count)+" 条）")
			}
			if tetherNatActive(p) {
				fs.TetherNat = tetherNatVerified(nat, p, fs)
			}
		}
	}

	// Coexistence of the resources this lease uses, checked against the lease
	// itself (never against what a fresh preflight would prefer): the mark bit
	// — including a foreign nat rule that reads our connmark —, the RPDB
	// priority, the routing table, the transparent port and the nat hooks.
	m.checkExclusive(ctx, l, ver, fs, rs, snap)

	// Transparent listeners of the mode recorded on the lease, including
	// ownership by the current core.
	fs.Listener = rs.listenerReport(ver, l.CoreStartTicks, l.Hybrid)
	if !fs.Listener.OK() {
		switch {
		case !fs.Listener.Known:
			fs.Problem = firstProblem(fs.Problem, ProblemUnknown)
			fs.Detail = append(fs.Detail, Bin(ver)+" 无法读取监听表，无法核验端口 "+strconv.Itoa(TProxyPort))
		case !fs.Listener.Present():
			fs.Problem = firstProblem(fs.Problem, ProblemMissing)
			fs.Detail = append(fs.Detail, Bin(ver)+" 透明监听缺失（"+listenerPortsDetail(ver, l.Hybrid)+"）")
		case fs.Listener.Ownership == OwnerForeign:
			fs.Problem = firstProblem(fs.Problem, ProblemConflict)
			fs.Detail = append(fs.Detail, Bin(ver)+" "+fs.Listener.Detail)
		default:
			// Ownership that cannot be verified is unknown, never healthy.
			fs.Problem = firstProblem(fs.Problem, ProblemUnknown)
			fs.Detail = append(fs.Detail, Bin(ver)+" 无法核验监听归属: "+fs.Listener.Detail)
		}
	}
}

// tetherNatVerified verifies the nat object of the IPv4 hybrid tether path
// against the model derived from the lease: the NSB_TETHER_NAT chain must exist
// with exactly the expected rules, and the nat PREROUTING chain must hold
// exactly one entry per shared interface, each counted individually. Any other
// jump into the chain is a foreign reference and therefore a conflict. Findings
// are reported on fs and the verdict is returned. References from chains other
// than PREROUTING are checked by the coexistence verdict, exactly like it is
// done for the mangle tether chain.
func tetherNatVerified(nat *Mangle, p Params, fs *FamilyStatus) bool {
	ok := true
	if !nat.HasChain(ChainTetherNat) {
		fs.Problem = firstProblem(fs.Problem, ProblemMissing)
		fs.Detail = append(fs.Detail, Bin(4)+" nat 缺少链 "+ChainTetherNat)
		return false
	}
	if !nat.HasChain("PREROUTING") {
		fs.Problem = firstProblem(fs.Problem, ProblemMissing)
		fs.Detail = append(fs.Detail, Bin(4)+" nat 缺少 PREROUTING 链")
		return false
	}
	want := TetherNatRules(p)
	got := nat.Rules(ChainTetherNat)
	if len(got) != len(want) {
		ok = false
		fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
		fs.Detail = append(fs.Detail, Bin(4)+" nat "+ChainTetherNat+" 规则数量 "+strconv.Itoa(len(got))+"，期望 "+strconv.Itoa(len(want)))
	} else {
		for i := range got {
			if normalizeRule(ruleLine(ChainTetherNat, got[i])) != normalizeRule(ruleLine(ChainTetherNat, want[i])) {
				ok = false
				fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
				fs.Detail = append(fs.Detail, Bin(4)+" nat "+ChainTetherNat+" 第 "+strconv.Itoa(i+1)+" 条规则被修改: "+
					normalizeRule(ruleLine(ChainTetherNat, got[i])))
				break
			}
		}
	}
	// One entry per shared interface, counted individually; anything else that
	// jumps into the chain is a foreign reference.
	preWant := HookTetherNatLines(p)
	preNorm := make([]string, 0, len(preWant))
	for _, line := range preWant {
		preNorm = append(preNorm, normalizeRule(line))
	}
	counts := make([]int, len(preNorm))
	for _, rule := range nat.Rules("PREROUTING") {
		if jumpTarget(rule) != ChainTetherNat {
			continue
		}
		line := normalizeRule(ruleLine("PREROUTING", rule))
		idx := -1
		for i, wantLine := range preNorm {
			if wantLine == line {
				idx = i
				break
			}
		}
		if idx < 0 {
			ok = false
			fs.Problem = firstProblem(fs.Problem, ProblemConflict)
			fs.Detail = append(fs.Detail, Bin(4)+" nat PREROUTING 出现未知的 "+ChainTetherNat+" 跳转: "+line)
			continue
		}
		counts[idx]++
	}
	for i, line := range preWant {
		switch counts[i] {
		case 1:
		case 0:
			ok = false
			fs.Problem = firstProblem(fs.Problem, ProblemMissing)
			fs.Detail = append(fs.Detail, Bin(4)+" nat PREROUTING 共享接管跳转缺失: "+line)
		default:
			ok = false
			fs.Problem = firstProblem(fs.Problem, ProblemDamaged)
			fs.Detail = append(fs.Detail, Bin(4)+" nat PREROUTING 共享接管跳转数量异常（"+strconv.Itoa(counts[i])+" 条）: "+line)
		}
	}
	return ok
}

// normalizeTetherHookLines returns the canonical tether PREROUTING entries of
// one family.
func normalizeTetherHookLines(p Params, ver int) []string {
	lines := HookTetherLines(p, ver)
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		out = append(out, normalizeRule(line))
	}
	return out
}

// listenerPortsDetail renders the sockets a family must own in one mode, for
// operator-facing detail lines.
func listenerPortsDetail(ver int, hybrid bool) string {
	w := listenerWantFor(ver, hybrid)
	return "TCP " + strconv.Itoa(w.TCPPort) + " / UDP " + strconv.Itoa(w.UDPPort)
}

// ruleMatchesMark reports whether an RPDB entry carries exactly our fwmark
// value and mask. A value that matches with a different mask is drift.
func ruleMatchesMark(l *Lease, r IPRule) bool {
	if !r.HasMark {
		return false
	}
	return r.FWMark == parseMarkValue(l.Mark) && r.FWMask == parseMask(l.Mark)
}

// markDriftDetail renders why an RPDB entry that references our pref and table
// is not ours: a mask or value drift, a missing fwmark, or duplicates.
func markDriftDetail(l *Lease, matching, drifted []IPRule) string {
	if len(drifted) > 0 {
		r := drifted[0]
		if !r.HasMark {
			return "RPDB 规则缺少 fwmark: " + r.Raw
		}
		if r.FWMark == parseMarkValue(l.Mark) {
			return "RPDB fwmark 掩码漂移: 实际 0x" + strconv.FormatUint(uint64(r.FWMark), 16) + "/0x" +
				strconv.FormatUint(uint64(r.FWMask), 16) + "，期望 " + l.Mark
		}
		return "RPDB fwmark 值与租约不符: 实际 " + r.Raw + "，期望 " + l.Mark
	}
	return "RPDB 规则重复（" + strconv.Itoa(len(matching)) + " 条）"
}

// scopeVerified checks the live takeover scope against the lease model. The
// model never contains a negated --uid-owner rule, so finding one in NSB_OUT
// means the scope was changed by hand (that shape was the retired single-line
// uid rule). In uid scope the dispatch chain must hold exactly one positive
// --uid-owner jump per managed UID followed by the final RETURN; in every other
// scope the dispatch chain must not exist at all.
func scopeVerified(snap *Mangle, p Params, ver int) bool {
	for _, r := range snap.Rules(ChainOut) {
		if isNegatedUIDRule(r) {
			return false
		}
	}
	if !ManagedUIDs(p) {
		return !snap.HasChain(ChainUID)
	}
	if !snap.HasChain(ChainUID) {
		return false
	}
	got := snap.Rules(ChainUID)
	want := UIDRules(p)
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if normalizeRule(ruleLine(ChainUID, got[i])) != normalizeRule(ruleLine(ChainUID, want[i])) {
			return false
		}
	}
	return true
}

// isNegatedUIDRule reports whether a rule is a negated --uid-owner match.
func isNegatedUIDRule(rule []string) bool {
	neg, owner := false, false
	for _, tok := range rule {
		switch tok {
		case "!":
			neg = true
		case "--uid-owner":
			owner = true
		}
	}
	return neg && owner
}

// nonEmptyLines splits command output into trimmed, non-empty lines.
func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if l := strings.TrimSpace(line); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// firstProblem keeps the most severe label: unknown > conflict > missing > damaged.
func firstProblem(cur, next string) string {
	rank := map[string]int{"": 0, ProblemDamaged: 1, ProblemMissing: 2, ProblemConflict: 3, ProblemUnknown: 4}
	if rank[next] > rank[cur] {
		return next
	}
	return cur
}
