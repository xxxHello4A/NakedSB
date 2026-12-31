package netrules

import (
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// v0.3.1 tether P0 fixes: protocol-explicit TPROXY, the exception block of the
// tether chains, and the IPv4 hybrid nat chain NSB_TETHER_NAT.
// ---------------------------------------------------------------------------

// assertNoAgnosticTproxy scans every table the fake models and fails when any
// TPROXY rule is protocol agnostic. The kernel rejects such a rule with EINVAL,
// so nothing in this package may ever emit one.
func assertNoAgnosticTproxy(t *testing.T, f *fakeSystem) {
	t.Helper()
	scan := func(table string, chains map[string][][]string) {
		for chain, rules := range chains {
			for _, r := range rules {
				if jumpTarget(r) != "TPROXY" {
					continue
				}
				if !hasProtoMatch(r) {
					t.Fatalf("%s %s 出现协议无关的 TPROXY 规则（内核会以 EINVAL 拒绝）: %v", table, chain, r)
				}
			}
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ver := range []int{4, 6} {
		scan(Bin(ver)+" mangle", f.chains[ver])
	}
	scan("iptables nat", f.nat)
}

// Scenario (tproxy + tether, dual stack): the tether chains carry the full
// exception block per shared interface — DNS 53 first, then DHCP, reserved
// (loopback and broadcast included), connected LAN subnets, and finally the
// protocol-explicit TPROXY rules. No nat object exists in this mode.
func TestV031TproxyTetherChainLayout(t *testing.T) {
	f := newFake()
	f.linkOut = linkListWithShare()
	m, lease := newTetherManager(t, f, false)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, _ := LoadLease(lease)
	if l == nil || l.Hybrid || !l.Tether {
		t.Fatalf("租约应为 tproxy + 共享接管: %v", l)
	}
	for _, ver := range []int{4, 6} {
		chain := TetherChain(ver)
		got := chainOf(f, ver, chain)
		want := TetherRules(l.Params(), ver)
		if !equalRules(got, want) {
			t.Fatalf("v%d %s 规则与模型不符:\n got=%v\nwant=%v", ver, chain, got, want)
		}
		// One block per shared interface, each rule scoped to its interface.
		blockLen := len(got) / len(sharedIfaces)
		if blockLen*len(sharedIfaces) != len(got) {
			t.Fatalf("v%d %s 规则数 %d 不是接口数的整数倍", ver, chain, len(got))
		}
		for i, iface := range sharedIfaces {
			block := got[i*blockLen : (i+1)*blockLen]
			for _, r := range block {
				if len(r) < 2 || r[0] != "-i" || r[1] != iface {
					t.Fatalf("v%d %s 第 %s 块的规则必须限定接口: %v", ver, chain, iface, r)
				}
			}
			// Fixed order inside the block: DNS 53 → DHCP → reserved → LAN →
			// the two takeover rules.
			dns, dhcp, reserved, lan, tproxy := -1, -1, -1, -1, -1
			protoSeen := map[string]bool{}
			for idx, r := range block {
				switch jumpTarget(r) {
				case "TPROXY":
					if !hasProtoMatch(r) {
						t.Fatalf("v%d %s TPROXY 规则必须显式指定协议: %v", ver, chain, r)
					}
					if containsToken(r, "--dport") {
						if dns < 0 {
							dns = idx
						}
					} else if tproxy < 0 {
						tproxy = idx
					}
					protoSeen[protoOf(r)] = true
				case "RETURN":
					switch {
					case containsToken(r, "--dport"):
						if dhcp < 0 {
							dhcp = idx
						}
					case containsToken(r, "-d"):
						if containsToken(r, "127.0.0.0/8") || containsToken(r, "::1/128") {
							if reserved < 0 {
								reserved = idx
							}
						} else if lan < 0 {
							lan = idx
						}
					}
				}
			}
			if dns <= 0 && dns != 0 {
				t.Fatalf("v%d %s %s 块缺少 DNS 53 接管规则: %v", ver, chain, iface, block)
			}
			if !(dns < dhcp && dhcp < reserved && reserved < lan && lan < tproxy) {
				t.Fatalf("v%d %s %s 块顺序应为 DNS→DHCP→保留→局域网→接管: dns=%d dhcp=%d reserved=%d lan=%d tproxy=%d",
					ver, chain, iface, dns, dhcp, reserved, lan, tproxy)
			}
			if len(protoSeen) != 2 || !protoSeen["tcp"] || !protoSeen["udp"] {
				t.Fatalf("v%d %s %s 块应同时接管 TCP 与 UDP: %v", ver, chain, iface, protoSeen)
			}
			// Loopback and the limited broadcast address are both returned.
			joined := strings.Join(chainRulesAsLines(block), " | ")
			loopback := "127.0.0.0/8"
			dhcpPorts := "67:68"
			if ver == 6 {
				loopback = "::1/128"
				dhcpPorts = "546:547"
			}
			if !strings.Contains(joined, "-d "+loopback+" -j RETURN") {
				t.Fatalf("v%d %s 必须放行 loopback: %s", ver, chain, joined)
			}
			if !strings.Contains(joined, "-p udp --dport "+dhcpPorts+" -j RETURN") {
				t.Fatalf("v%d %s 必须放行 DHCP %s: %s", ver, chain, dhcpPorts, joined)
			}
			if ver == 4 && !strings.Contains(joined, "-d 255.255.255.255/32 -j RETURN") {
				t.Fatalf("v%d %s 必须放行广播地址: %s", ver, chain, joined)
			}
			if !strings.Contains(joined, "-d 192.168.1.0/24 -j RETURN") && ver == 4 {
				t.Fatalf("v%d %s 必须放行直连局域网: %s", ver, chain, joined)
			}
		}
	}
	assertNoAgnosticTproxy(t, f)
	// The classic tproxy mode never touches the nat table.
	if nat := natOwnChainsOf(f); len(nat) != 0 {
		t.Fatalf("tproxy 模式不得创建 nat 自有链: %v", nat)
	}
	if len(natHookLines(f, "PREROUTING")) != 0 || len(natHookLines(f, "OUTPUT")) != 0 {
		t.Fatalf("tproxy 模式不得写入 nat 规则: %v %v", natHookLines(f, "PREROUTING"), natHookLines(f, "OUTPUT"))
	}
	for _, c := range f.calls {
		if strings.Contains(c, "-t nat") {
			t.Fatalf("tproxy 模式不得读写 nat 表: %s", c)
		}
	}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() || !st.V4.Tether || !st.V6.Tether || !st.V4.TetherNat || !st.V6.TetherNat {
		t.Fatalf("tproxy + 共享接管状态不符: %s %+v %v", st.State, st, st.Detail)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	noOwnResidue(t, m, f)
}

// protoOf returns the protocol a rule matches, or "" when it names none.
func protoOf(rule []string) string {
	for i := 0; i+1 < len(rule); i++ {
		if rule[i] == "-p" {
			return rule[i+1]
		}
	}
	return ""
}

// Scenario (hybrid + tether): IPv4 takes UDP over the mangle tether chain and
// TCP over the nat chain NSB_TETHER_NAT, IPv6 keeps TCP+UDP TPROXY, the nat
// OUTPUT redirect hook stays exactly one rule, and the lease records the nat
// ownership item.
func TestV031HybridTetherDataPlaneLayout(t *testing.T) {
	f := newFake()
	f.linkOut = linkListWithShare()
	m, lease := newTetherManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, _ := LoadLease(lease)
	if l == nil || !l.Hybrid || !l.Tether || !equalStrings(l.TetherIfaces, sharedIfaces) {
		t.Fatalf("租约应为混合 + 共享接管: %v", l)
	}
	if !l.Owns("4TETHER") || !l.Owns("6TETHER") || !l.Owns("4TETHERNAT") {
		t.Fatalf("租约必须记录共享接管与共享接管 nat 所有权: %v", l.Owned)
	}
	if err := l.Validate(); err != nil {
		t.Fatalf("携带共享接管 nat 所有权的租约必须可校验: %v", err)
	}
	// mangle: IPv4 tether chain takes UDP only, IPv6 keeps both protocols.
	for _, r := range chainOf(f, 4, ChainTether) {
		if jumpTarget(r) != "TPROXY" {
			continue
		}
		if !hasProtoMatch(r) || protoOf(r) != "udp" || !strings.Contains(strings.Join(r, " "), "--on-port 7893") {
			t.Fatalf("混合模式 v4 共享接管链只能有 UDP TPROXY 7893: %v", r)
		}
	}
	if got, want := chainOf(f, 4, ChainTether), TetherRules(l.Params(), 4); !equalRules(got, want) {
		t.Fatalf("混合模式 v4 共享接管链与模型不符:\n got=%v\nwant=%v", got, want)
	}
	if got, want := chainOf(f, 6, ChainTether6), TetherRules(l.Params(), 6); !equalRules(got, want) {
		t.Fatalf("混合模式 v6 共享接管链与模型不符:\n got=%v\nwant=%v", got, want)
	}
	for _, r := range chainOf(f, 6, ChainTether6) {
		if jumpTarget(r) == "TPROXY" && protoOf(r) == "" {
			t.Fatalf("混合模式 v6 共享接管链的 TPROXY 必须带协议: %v", r)
		}
	}
	// nat: the dedicated chain, rule for rule.
	natChain := natChainOf(f, ChainTetherNat)
	want := TetherNatRules(l.Params())
	if !equalRules(natChain, want) {
		t.Fatalf("nat %s 规则不符:\n got=%v\nwant=%v", ChainTetherNat, natChain, want)
	}
	// DNS 53 first, then reserved (loopback/broadcast), then LAN, then the
	// catch-all TCP redirect to the hybrid redirect port.
	lines := chainRulesAsLines(natChain)
	if lines[0] != "-p tcp --dport 53 -j REDIRECT --to-ports 7892" {
		t.Fatalf("nat 共享接管链必须先接管 TCP DNS 53: %s", lines[0])
	}
	last := lines[len(lines)-1]
	if last != "-p tcp -j REDIRECT --to-ports 7892" {
		t.Fatalf("nat 共享接管链末条应为其余 TCP 重定向: %s", last)
	}
	joined := strings.Join(lines, " | ")
	for _, need := range []string{
		"-d 127.0.0.0/8 -j RETURN",
		"-d 255.255.255.255/32 -j RETURN",
		"-d 192.168.1.0/24 -j RETURN",
	} {
		if !strings.Contains(joined, need) {
			t.Fatalf("nat 共享接管链缺少放行规则 %q: %s", need, joined)
		}
	}
	// nat PREROUTING: one -p tcp entry per shared interface.
	natPre := map[string]int{}
	for _, line := range natHookLines(f, "PREROUTING") {
		natPre["-A PREROUTING "+line]++
	}
	for _, line := range HookTetherNatLines(l.Params()) {
		if natPre[line] != 1 {
			t.Fatalf("nat PREROUTING 应有 1 条 %q，实际 %d: %v", line, natPre[line], natPre)
		}
	}
	if len(natPre) != len(sharedIfaces) {
		t.Fatalf("nat PREROUTING 只应有共享接管入口: %v", natPre)
	}
	// The hybrid nat OUTPUT redirect stays the single rule it was.
	if got := natHookLines(f, "OUTPUT"); len(got) != 1 || !strings.Contains(got[0], "-j REDIRECT --to-ports 7892") {
		t.Fatalf("nat OUTPUT 混合重定向应仍为单条规则: %v", got)
	}
	assertNoAgnosticTproxy(t, f)
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() || !st.V4.Nat || !st.V4.Tether || !st.V4.TetherNat || !st.V6.Tether || !st.V6.TetherNat {
		t.Fatalf("混合 + 共享接管状态不符: %s %+v %v", st.State, st, st.Detail)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	noOwnResidue(t, m, f)
	if st, _ := m.Status(ctx()); st.State != "down" {
		t.Fatalf("撤销后状态应为 down，实际 %s", st.State)
	}
}

// Scenario (hybrid + tether): drift of the nat tether object is reported
// precisely — a modified chain rule is damage, a missing entry is missing, a
// duplicate is damage, and an entry of another shape is a conflict.
func TestV031HybridTetherNatStatusDrift(t *testing.T) {
	f := newFake()
	f.linkOut = linkListWithShare()
	m, lease := newTetherManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if l, _ := LoadLease(lease); l == nil || !l.Owns(tetherNatLeaseKey) {
		t.Fatalf("租约必须记录 nat 所有权: %v", l)
	}
	savedChain := natChainOf(f, ChainTetherNat)
	savedPre := natChainOf(f, "PREROUTING")

	// 1. A modified rule inside the nat chain.
	broken := make([][]string, len(savedChain))
	for i := range savedChain {
		broken[i] = append([]string{}, savedChain[i]...)
	}
	broken[len(broken)-1] = []string{"-p", "tcp", "-j", "ACCEPT"}
	f.mu.Lock()
	f.nat[ChainTetherNat] = broken
	f.mu.Unlock()
	st, _ := m.Status(ctx())
	if st.Up() || st.V4.TetherNat || !st.V4.Nat || st.V4.Problem != ProblemDamaged {
		t.Fatalf("nat 共享接管链被改动应报 damaged 且仅 tether_nat 降级: %s %+v %v", st.State, st.V4, st.Detail)
	}
	if !strings.Contains(strings.Join(st.Detail, " "), ChainTetherNat) {
		t.Fatalf("详情应指明 nat 链: %v", st.Detail)
	}
	f.mu.Lock()
	f.nat[ChainTetherNat] = savedChain
	f.mu.Unlock()

	// 2. A missing nat PREROUTING entry.
	var missing [][]string
	for _, r := range savedPre {
		if jumpTarget(r) == ChainTetherNat && containsToken(r, "ap0") {
			continue
		}
		missing = append(missing, r)
	}
	f.mu.Lock()
	f.nat["PREROUTING"] = missing
	f.mu.Unlock()
	st, _ = m.Status(ctx())
	if st.Up() || st.V4.TetherNat || st.V4.Problem != ProblemMissing ||
		!strings.Contains(strings.Join(st.Detail, " "), "nat PREROUTING 共享接管跳转缺失") {
		t.Fatalf("缺少 nat 共享接管入口应报 missing: %s %+v %v", st.State, st.V4, st.Detail)
	}

	// 3. A duplicated entry.
	var dupRule []string
	for _, r := range savedPre {
		if jumpTarget(r) == ChainTetherNat && containsToken(r, "ap0") {
			dupRule = append([]string{}, r...)
			break
		}
	}
	if dupRule == nil {
		t.Fatal("前置条件失败：找不到 ap0 的 nat 入口")
	}
	dup := append([][]string{dupRule}, savedPre...)
	f.mu.Lock()
	f.nat["PREROUTING"] = dup
	f.mu.Unlock()
	st, _ = m.Status(ctx())
	if st.Up() || st.V4.TetherNat || st.V4.Problem != ProblemDamaged {
		t.Fatalf("重复的 nat 共享接管入口应报 damaged: %s %+v", st.State, st.V4)
	}

	// 4. An entry of an unknown shape (no -p tcp) is a foreign reference.
	f.mu.Lock()
	f.nat["PREROUTING"] = append(append([][]string{}, savedPre...), []string{"-i", "ap0", "-j", ChainTetherNat})
	f.mu.Unlock()
	st, _ = m.Status(ctx())
	if st.Up() || st.V4.TetherNat || st.V4.Problem != ProblemConflict ||
		!strings.Contains(strings.Join(st.Detail, " "), "未知的 "+ChainTetherNat+" 跳转") {
		t.Fatalf("未知形状的 nat 跳转应报 conflict: %s %+v %v", st.State, st.V4, st.Detail)
	}

	// 5. An unreadable nat table is unknown, never healthy: the nat tether
	//    object cannot be verified and the family is not reported up.
	f.mu.Lock()
	f.nat["PREROUTING"] = savedPre
	f.mu.Unlock()
	f.failOn["iptables -t nat -S"] = 1
	st, _ = m.Status(ctx())
	delete(f.failOn, "iptables -t nat -S")
	if st.Up() || st.V4.TetherNat || st.V4.Nat || st.Problem != ProblemUnknown {
		t.Fatalf("nat 表不可读必须报 unknown 且不健康: %s %+v", st.State, st.V4)
	}

	// 6. Restored: healthy again.
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() || !st.V4.TetherNat {
		t.Fatalf("恢复后状态应回到 up: %s %+v %v", st.State, st.V4, st.Detail)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	noOwnResidue(t, m, f)
}

// Scenario (hybrid + tether): a foreign nat chain jumping into NSB_TETHER_NAT is
// a coexistence conflict; the cleanup refuses to delete unknown objects and the
// lease is kept until a human removes the foreign rule.
func TestV031HybridTetherNatForeignReference(t *testing.T) {
	f := newFake()
	f.linkOut = linkListWithShare()
	m, lease := newTetherManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	f.mu.Lock()
	f.nat["CUSTOM"] = [][]string{{"-i", "ap0", "-p", "tcp", "-j", ChainTetherNat}}
	f.mu.Unlock()
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if st.Up() || st.Problem != ProblemConflict || !strings.Contains(strings.Join(st.Detail, " "), "外部引用") {
		t.Fatalf("外部引用 nat 共享接管链应报 conflict: %s %v", st.State, st.Detail)
	}
	err = m.Remove(ctx())
	if ne, ok := err.(*Error); !ok || ne.Kind != KindVerify {
		t.Fatalf("存在外部引用时清理必须停下，实际 %v", err)
	}
	l, _ := LoadLease(lease)
	if l == nil || l.State != LeasePartial || !l.Owns(tetherNatLeaseKey) {
		t.Fatalf("清理失败必须保留租约与 nat 所有权: %v", l)
	}
	if got, want := natChainOf(f, ChainTetherNat), TetherNatRules(l.Params()); !equalRules(got, want) {
		t.Fatalf("仍被引用的 nat 共享接管链不得被清空: %v", got)
	}
	// The foreign rule goes away: the resumed cleanup completes.
	f.mu.Lock()
	delete(f.nat, "CUSTOM")
	f.mu.Unlock()
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("清除外部引用后应可撤销: %v", err)
	}
	noOwnResidue(t, m, f)
}

// Scenario: the connected subnets change while the share takeover is active.
// Both tether chains and the hybrid nat chain embed the LAN exception block, so
// the increment must be a full rebuild through the old lease: the chains may
// never keep the subnets that went away.
func TestV031TetherLANChangeRebuilds(t *testing.T) {
	for _, hybrid := range []bool{false, true} {
		name := "tproxy"
		if hybrid {
			name = "hybrid"
		}
		t.Run(name, func(t *testing.T) {
			f := newFake()
			f.linkOut = linkListWithShare()
			m, lease := newTetherManager(t, f, hybrid)
			if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			// The hotspot client's network is renumbered.
			f.addrOut[4] = "1: lo    inet 127.0.0.1/8 scope host lo\n" +
				"2: wlan0    inet 192.168.2.5/24 brd 192.168.2.255 scope global wlan0\n"
			f.addrOut[6] = "1: lo    inet6 ::1/128 scope host lo\n" +
				"2: wlan0    inet6 fd00:2::5/64 scope global wlan0\n"
			f.calls = nil
			if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
				t.Fatalf("局域网变化 Apply: %v", err)
			}
			l, _ := LoadLease(lease)
			if l == nil || !equalStrings(l.LAN4, []string{"192.168.2.0/24"}) || !equalStrings(l.LAN6, []string{"fd00:2::/64"}) {
				t.Fatalf("租约应记录新的直连子网: %v", l)
			}
			// The rebuild must have replaced the tether chains instead of
			// patching NSB_OUT only.
			rebuilt := false
			for _, c := range f.writeCommands() {
				if strings.Contains(c, "-X "+ChainTether) || strings.Contains(c, "-F "+ChainTether) {
					rebuilt = true
				}
				if strings.Contains(c, "-I "+ChainOut+" ") || strings.Contains(c, "-D "+ChainOut+" ") {
					t.Fatalf("带共享接管时不得走 NSB_OUT 增量路径: %s", c)
				}
			}
			if !rebuilt {
				t.Fatalf("局域网变化后共享接管链必须重建: %v", f.writeCommands())
			}
			for _, ver := range []int{4, 6} {
				got := chainOf(f, ver, TetherChain(ver))
				if !equalRules(got, TetherRules(l.Params(), ver)) {
					t.Fatalf("v%d 共享接管链未随局域网变化刷新:\n got=%v\nwant=%v", ver, got, TetherRules(l.Params(), ver))
				}
				joined := strings.Join(chainRulesAsLines(got), " | ")
				stale := "192.168.1.0/24"
				fresh := "192.168.2.0/24"
				if ver == 6 {
					stale, fresh = "fd00:1::/64", "fd00:2::/64"
				}
				if strings.Contains(joined, stale) {
					t.Fatalf("v%d 共享接管链仍含旧子网 %s: %s", ver, stale, joined)
				}
				if !strings.Contains(joined, "-d "+fresh+" -j RETURN") {
					t.Fatalf("v%d 共享接管链缺少新子网 %s 的放行: %s", ver, fresh, joined)
				}
				for _, line := range chainRulesAsLines(OutRules(l.Params(), ver)) {
					if strings.Contains(line, stale) {
						t.Fatalf("v%d NSB_OUT 仍含旧子网: %s", ver, line)
					}
				}
			}
			if hybrid {
				if got, want := natChainOf(f, ChainTetherNat), TetherNatRules(l.Params()); !equalRules(got, want) {
					t.Fatalf("nat 共享接管链未随局域网变化刷新:\n got=%v\nwant=%v", got, want)
				}
				joined := strings.Join(natHookLines(f, "PREROUTING"), " | ")
				if strings.Contains(joined, "-i ap0 -p tcp -j "+ChainTetherNat) &&
					!strings.Contains(joined, "-i "+sharedIfaces[0]+" -p tcp -j "+ChainTetherNat) {
					t.Fatalf("nat 共享接管入口缺失: %s", joined)
				}
			}
			st, err := m.Status(ctx())
			if err != nil {
				t.Fatal(err)
			}
			if !st.Up() {
				t.Fatalf("局域网变化后状态应为 up: %s %v", st.State, st.Detail)
			}
			if err := m.Remove(ctx()); err != nil {
				t.Fatalf("Remove: %v", err)
			}
			noOwnResidue(t, m, f)
		})
	}
}

// Scenario (hybrid + tether): the shared interface list changes. The nat
// PREROUTING entries and the nat chain follow it exactly, with no stale entry
// of an interface that went away.
func TestV031HybridTetherIfaceChangeRefreshesNat(t *testing.T) {
	f := newFake()
	f.linkOut = linkLine(1, "lo") + linkLine(2, "wlan0") + linkLine(3, "rmnet_data0") +
		linkLine(4, "ap0") + linkLine(5, "usb0")
	m, lease := newTetherManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if n := countNatEntries(f); n != 2 {
		t.Fatalf("两个共享接口应有 2 条 nat 入口，实际 %d: %v", n, natHookLines(f, "PREROUTING"))
	}
	// A third client: rndis0 comes up, usb0 goes away.
	f.linkOut = linkLine(1, "lo") + linkLine(2, "wlan0") + linkLine(3, "rmnet_data0") +
		linkLine(4, "ap0") + linkLine(5, "rndis0")
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("接口变化 Apply: %v", err)
	}
	l, _ := LoadLease(lease)
	if !equalStrings(l.TetherIfaces, []string{"ap0", "rndis0"}) {
		t.Fatalf("租约应记录新的接口列表: %v", l.TetherIfaces)
	}
	lines := natHookLines(f, "PREROUTING")
	if len(lines) != 2 {
		t.Fatalf("nat PREROUTING 应只有 2 条共享接管入口，实际 %v", lines)
	}
	joined := strings.Join(lines, " | ")
	if !strings.Contains(joined, "-i ap0 -p tcp -j "+ChainTetherNat) ||
		!strings.Contains(joined, "-i rndis0 -p tcp -j "+ChainTetherNat) {
		t.Fatalf("nat PREROUTING 应跟随新的接口列表: %v", lines)
	}
	if strings.Contains(joined, "usb0") {
		t.Fatalf("已消失的接口不得残留 nat 入口: %v", lines)
	}
	if got, want := natChainOf(f, ChainTetherNat), TetherNatRules(l.Params()); !equalRules(got, want) {
		t.Fatalf("nat 共享接管链不符: %v", got)
	}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() || !equalStrings(st.TetherIfaces, []string{"ap0", "rndis0"}) {
		t.Fatalf("接口变化后状态应为 up: %s %+v %v", st.State, st, st.Detail)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	noOwnResidue(t, m, f)
}

// countNatEntries counts the nat PREROUTING entries that jump into the tether
// nat chain.
func countNatEntries(f *fakeSystem) int {
	n := 0
	for _, r := range natChainOf(f, "PREROUTING") {
		if jumpTarget(r) == ChainTetherNat {
			n++
		}
	}
	return n
}

// Scenario (hybrid + tether, full cleanup): Remove detaches the nat PREROUTING
// entries before the chain they reference, then the nat chain, the mangle tether
// chains and their hooks; afterwards the whole data plane — mangle of both
// families and the nat table — is free of any NakedSB object, the lease is gone
// and a second Remove is a verified no-op.
func TestV031HybridTetherFullCleanup(t *testing.T) {
	f := newFake()
	f.linkOut = linkListWithShare()
	m, lease := newTetherManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	f.calls = nil
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	writes := f.writeCommands()
	delNatHook, flushNatChain, delMangleHook, flushMangleChain := -1, -1, -1, -1
	for i, c := range writes {
		switch {
		case strings.Contains(c, "-t nat -D PREROUTING") && strings.Contains(c, ChainTetherNat):
			if delNatHook < 0 {
				delNatHook = i
			}
		case strings.Contains(c, "-t nat -F "+ChainTetherNat):
			flushNatChain = i
		case strings.Contains(c, "-D PREROUTING") && strings.Contains(c, "-j "+ChainTether):
			if delMangleHook < 0 {
				delMangleHook = i
			}
		case strings.HasSuffix(c, "-F "+ChainTether):
			flushMangleChain = i
		}
	}
	if delNatHook < 0 || flushNatChain < 0 || delNatHook > flushNatChain {
		t.Fatalf("必须先摘 nat 入口再删 nat 链: hook=%d flush=%d writes=%v", delNatHook, flushNatChain, writes)
	}
	if delMangleHook < 0 || flushMangleChain < 0 || delMangleHook > flushMangleChain {
		t.Fatalf("必须先摘 mangle 入口再删共享接管链: hook=%d flush=%d writes=%v", delMangleHook, flushMangleChain, writes)
	}
	// The nat OUTPUT redirect goes before anything it feeds.
	for i, c := range writes {
		if strings.Contains(c, "-t nat -D OUTPUT") && i > delNatHook {
			t.Fatalf("nat OUTPUT 重定向应先于共享接管 nat 入口撤回: %v", writes)
		}
	}
	noOwnResidue(t, m, f)
	for _, hook := range []string{"PREROUTING", "OUTPUT", "INPUT", "POSTROUTING"} {
		if got := natHookLines(f, hook); len(got) != 0 {
			t.Fatalf("撤销后 nat %s 应为空: %v", hook, got)
		}
	}
	if l, err := LoadLease(lease); err != nil || l != nil {
		t.Fatalf("撤销后不应保留租约: %v %v", l, err)
	}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "down" {
		t.Fatalf("撤销后状态应为 down，实际 %s: %v", st.State, st.Detail)
	}
	// Idempotent: a second Remove proves absence and writes nothing.
	f.calls = nil
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("重复 Remove 应成功: %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("无残留时 Remove 不得写入: %v", w)
	}
}

// Scenario (hybrid + tether, rollback): a failing write of the nat tether object
// rolls the whole increment back — the nat chain, its rules, its hooks, the
// mangle tether objects, the lease: nothing is left behind.
func TestV031HybridTetherNatWriteFailureRollsBack(t *testing.T) {
	for _, failOn := range []string{
		"-t nat -N " + ChainTetherNat,
		"-t nat -A " + ChainTetherNat + " -p tcp --dport 53",
		"-I PREROUTING 1 -i ap0 -p tcp -j " + ChainTetherNat,
	} {
		t.Run(failOn, func(t *testing.T) {
			f := newFake()
			f.linkOut = linkListWithShare()
			f.writeFail = failOn
			m, lease := newTetherManager(t, f, true)
			if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
				t.Fatalf("%q 注入失败后 Apply 必须报错", failOn)
			}
			if l, err := LoadLease(lease); err != nil || l != nil {
				t.Fatalf("回退后不得留下租约: %v %v", l, err)
			}
			for _, ver := range []int{4, 6} {
				if own := ownChainsOf(f, ver); len(own) > 0 {
					t.Fatalf("回退后 v%d 不得残留自有链: %v", ver, own)
				}
				if pre := chainOf(f, ver, "PREROUTING"); len(pre) != 0 {
					t.Fatalf("回退后 v%d PREROUTING 必须为空: %v", ver, pre)
				}
			}
			if nat := natOwnChainsOf(f); len(nat) != 0 {
				t.Fatalf("回退后 nat 不得残留自有链: %v", nat)
			}
			for _, hook := range []string{"PREROUTING", "OUTPUT"} {
				if got := natHookLines(f, hook); len(got) != 0 {
					t.Fatalf("回退后 nat %s 必须为空: %v", hook, got)
				}
			}
			f.writeFail = ""
			noOwnResidue(t, m, f)
			st, err := m.Status(ctx())
			if err != nil {
				t.Fatal(err)
			}
			if st.State != "down" {
				t.Fatalf("回退后状态应为 down，实际 %s: %v", st.State, st.Detail)
			}
		})
	}
}

// Scenario: the lease records the nat ownership item like every other object;
// an unprovable combination is refused instead of being guessed, and an unknown
// key stays unparsable.
func TestV031TetherNatLeaseValidation(t *testing.T) {
	// A consistent hybrid + tether lease with the nat item is accepted.
	if err := validateLease(t, func(l *Lease) {
		l.Hybrid = true
		l.Tether = true
		l.TetherIfaces = []string{"ap0"}
		l.Owned = []string{"4OUT", "4TETHER", "4TETHERNAT"}
	}); err != nil {
		t.Errorf("合法的混合共享接管租约必须通过校验: %v", err)
	}
	// Without hybrid mode there is no nat chain.
	if err := validateLease(t, func(l *Lease) {
		l.Tether = true
		l.TetherIfaces = []string{"ap0"}
		l.Owned = []string{"4OUT", "4TETHER", "4TETHERNAT"}
	}); err == nil {
		t.Error("未声明混合模式却记录 4TETHERNAT 必须被拒绝")
	}
	// Without tether takeover there is no nat chain either.
	if err := validateLease(t, func(l *Lease) {
		l.Hybrid = true
		l.Owned = []string{"4OUT", "4NAT", "4TETHERNAT"}
	}); err == nil {
		t.Error("未声明共享接管却记录 4TETHERNAT 必须被拒绝")
	}
	// Tether enabled without any interface cannot derive the chain.
	if err := validateLease(t, func(l *Lease) {
		l.Hybrid = true
		l.Tether = true
		l.Owned = []string{"4OUT", "4NAT", "4TETHERNAT"}
	}); err == nil {
		t.Error("没有共享接口却记录 4TETHERNAT 必须被拒绝")
	}
	// Hybrid mode without IPv4 cannot own any IPv4 item.
	if err := validateLease(t, func(l *Lease) {
		l.Hybrid = true
		l.V4 = false
		l.Tether = true
		l.TetherIfaces = []string{"ap0"}
		l.Owned = []string{"6OUT", "6TETHER", "4TETHERNAT"}
	}); err == nil {
		t.Error("未启用 IPv4 却记录 4TETHERNAT 必须被拒绝")
	}
	// The key set stays closed.
	for _, key := range []string{"4TETHERNATX", "6TETHERNAT", "4TETHER_NAT"} {
		if err := validateLease(t, func(l *Lease) {
			l.Hybrid = true
			l.Tether = true
			l.TetherIfaces = []string{"ap0"}
			l.Owned = []string{"4OUT", key}
		}); err == nil {
			t.Errorf("未知所有权项 %q 必须被拒绝", key)
		}
	}
}

// Scenario: an object whose content cannot be proven ours is never deleted. A
// foreign rule appended inside NSB_TETHER_NAT stops the cleanup, keeps the
// lease and leaves the chain untouched; the same holds for a chain somebody
// else recreated with different rules.
func TestV031TetherNatUnprovenContentStopsCleanup(t *testing.T) {
	t.Run("appended foreign rule", func(t *testing.T) {
		f := newFake()
		f.linkOut = linkListWithShare()
		m, lease := newTetherManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		f.mu.Lock()
		f.nat[ChainTetherNat] = append(f.nat[ChainTetherNat], []string{"-s", "10.0.0.0/8", "-j", "ACCEPT"})
		f.mu.Unlock()
		err := m.Remove(ctx())
		if ne, ok := err.(*Error); !ok || ne.Kind != KindVerify {
			t.Fatalf("含未知规则的 nat 链不得被清空，实际 %v", err)
		}
		l, _ := LoadLease(lease)
		if l == nil || l.State != LeasePartial || !l.Owns(tetherNatLeaseKey) {
			t.Fatalf("清理中止必须保留租约与 nat 所有权: %v", l)
		}
		got := natChainOf(f, ChainTetherNat)
		if len(got) != len(TetherNatRules(l.Params()))+1 {
			t.Fatalf("含未知规则的 nat 链不得被改动: %v", got)
		}
		// A status pass reports the damage instead of claiming health.
		if st, _ := m.Status(ctx()); st.Up() {
			t.Fatalf("未知规则下状态不得为 up: %+v", st)
		}
		// The foreign rule goes away: the cleanup completes.
		f.mu.Lock()
		f.nat[ChainTetherNat] = f.nat[ChainTetherNat][:len(f.nat[ChainTetherNat])-1]
		f.mu.Unlock()
		if err := m.Remove(ctx()); err != nil {
			t.Fatalf("清除未知规则后应可撤销: %v", err)
		}
		noOwnResidue(t, m, f)
	})
	t.Run("recreated chain", func(t *testing.T) {
		f := newFake()
		f.linkOut = linkListWithShare()
		m, lease := newTetherManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// Somebody else replaced the chain content with a single redirect.
		f.mu.Lock()
		f.nat[ChainTetherNat] = [][]string{{"-p", "tcp", "-j", "REDIRECT", "--to-ports", "9999"}}
		f.mu.Unlock()
		err := m.Remove(ctx())
		if ne, ok := err.(*Error); !ok || ne.Kind != KindVerify {
			t.Fatalf("被他人重建的 nat 链不得被清空，实际 %v", err)
		}
		if got := natChainOf(f, ChainTetherNat); len(got) != 1 || !strings.Contains(strings.Join(got[0], " "), "9999") {
			t.Fatalf("被他人重建的 nat 链必须原样保留: %v", got)
		}
		if l, _ := LoadLease(lease); l == nil || !l.Owns(tetherNatLeaseKey) {
			t.Fatalf("清理中止必须保留 nat 所有权: %v", l)
		}
	})
	t.Run("recreated mangle chain", func(t *testing.T) {
		f := newFake()
		f.linkOut = linkListWithShare()
		m, _ := newTetherManager(t, f, false)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		f.mu.Lock()
		f.chains[4][ChainTether] = [][]string{{"-i", "ap0", "-p", "tcp", "-j", "ACCEPT"}}
		f.mu.Unlock()
		err := m.Remove(ctx())
		if ne, ok := err.(*Error); !ok || ne.Kind != KindVerify {
			t.Fatalf("被他人重建的共享接管链不得被清空，实际 %v", err)
		}
		if got := chainOf(f, 4, ChainTether); len(got) != 1 || strings.Join(got[0], " ") != "-i ap0 -p tcp -j ACCEPT" {
			t.Fatalf("被他人重建的共享接管链必须原样保留: %v", got)
		}
	})
}

// Scenario: without a lease an NSB_TETHER_NAT chain in the nat table is an
// unowned residue: reported, never deleted, and the next Apply refuses to
// guess.
func TestV031TetherNatResidueWithoutLease(t *testing.T) {
	f := newFake()
	f.linkOut = linkListWithShare()
	p := Params{Mark: "0x10000000", Port: TProxyPort, V4: true, V6: true, Hybrid: true,
		Tether: true, TetherIfaces: []string{"ap0"}}
	f.mu.Lock()
	f.nat[ChainTetherNat] = TetherNatRules(p)
	f.nat["PREROUTING"] = append(f.nat["PREROUTING"], []string{"-i", "ap0", "-p", "tcp", "-j", ChainTetherNat})
	f.mu.Unlock()
	m, _ := newTetherManager(t, f, true)
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "orphan" || st.Problem != ProblemConflict {
		t.Fatalf("无租约的 nat 自有链应报 orphan/conflict，实际 %s/%s: %v", st.State, st.Problem, st.Detail)
	}
	err = m.Remove(ctx())
	if ne, ok := err.(*Error); !ok || ne.Kind != KindOrphan {
		t.Fatalf("无租约残留时 Remove 必须报 orphan，实际 %v", err)
	}
	if len(f.writeCommands()) != 0 {
		t.Fatalf("无租约时不得写入: %v", f.writeCommands())
	}
	probe, err := m.Probe(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if probe.Orphan {
		t.Fatalf("nat 自有链不是 mangle 残留: %v", probe.OwnChains)
	}
	if !strings.Contains(strings.Join(probe.Conflicts, " "), ChainTetherNat) {
		t.Fatalf("预检应把无租约的 nat 自有链报为冲突: %v", probe.Conflicts)
	}
	err = m.Apply(ctx(), Scope{Kind: ScopeAll})
	if ne, ok := err.(*Error); !ok || ne.Kind != KindConflict {
		t.Fatalf("存在无主 nat 自有链时 Apply 必须拒绝，实际 %v", err)
	}
	if len(f.writeCommands()) != 0 {
		t.Fatalf("残留存在时不得写入: %v", f.writeCommands())
	}
}
