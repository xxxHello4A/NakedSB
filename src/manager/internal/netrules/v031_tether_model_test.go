package netrules

import (
	"strings"
	"testing"
)

// Model-level checks of the v0.3.1 tether layout that do not need a fake system.

// A connected subnet that overlaps the FakeIP pool can never be excluded from
// the tether path: neither the mangle tether chains nor the hybrid nat chain may
// return it, exactly like NSB_OUT never excludes it.
func TestV031TetherNeverExcludesFakeIP(t *testing.T) {
	p := Params{Mark: "0x10000000", Port: TProxyPort, V4: true, V6: true, Hybrid: true,
		Tether: true, TetherIfaces: []string{"ap0"},
		LAN4: []string{"192.168.1.0/24", FakeIP4, "198.19.4.0/24"},
		LAN6: []string{"fd00:1::/64"}}
	for _, ver := range []int{4, 6} {
		joined := strings.Join(chainRulesAsLines(TetherRules(p, ver)), " | ")
		if strings.Contains(joined, FakeIP4) || strings.Contains(joined, "198.19.4.0/24") {
			t.Fatalf("v%d 共享接管链不得放行 FakeIP 网段: %s", ver, joined)
		}
		if ver == 4 && !strings.Contains(joined, "-d 192.168.1.0/24 -j RETURN") {
			t.Fatalf("v4 共享接管链应放行直连局域网: %s", joined)
		}
	}
	nat := strings.Join(chainRulesAsLines(TetherNatRules(p)), " | ")
	if strings.Contains(nat, FakeIP4) || strings.Contains(nat, "198.19.4.0/24") {
		t.Fatalf("共享接管 nat 链不得放行 FakeIP 网段: %s", nat)
	}
	if !strings.Contains(nat, "-d 192.168.1.0/24 -j RETURN") {
		t.Fatalf("共享接管 nat 链应放行直连局域网: %s", nat)
	}
}

// The tether nat object exists in IPv4 hybrid mode only: the classic tproxy mode
// and IPv6 never have one, and without a shared interface nothing is derived.
func TestV031TetherNatModelScope(t *testing.T) {
	base := Params{Mark: "0x10000000", Port: TProxyPort, V4: true, V6: true,
		Tether: true, TetherIfaces: []string{"ap0"}}
	if tetherNatActive(base) || TetherNatRules(base) != nil || len(HookTetherNat(base)) != 0 ||
		len(HookTetherNatLines(base)) != 0 {
		t.Fatal("tproxy 模式不得生成共享接管 nat 对象")
	}
	hyb := base
	hyb.Hybrid = true
	if !tetherNatActive(hyb) {
		t.Fatal("混合模式 + 共享接口应生成共享接管 nat 对象")
	}
	rules := TetherNatRules(hyb)
	if len(rules) == 0 || jumpTarget(rules[len(rules)-1]) != "REDIRECT" {
		t.Fatalf("共享接管 nat 链末条应为重定向: %v", rules)
	}
	for _, r := range rules {
		if jumpTarget(r) == "REDIRECT" && protoOf(r) != "tcp" {
			t.Fatalf("共享接管 nat 链只应重定向 TCP: %v", r)
		}
		if jumpTarget(r) != "REDIRECT" && !containsToken(r, "-d") {
			t.Fatalf("共享接管 nat 链的放行规则必须指明目的地: %v", r)
		}
	}
	// Without an interface nothing at all is derived.
	empty := hyb
	empty.TetherIfaces = nil
	if tetherNatActive(empty) || TetherNatRules(empty) != nil || len(HookTetherNat(empty)) != 0 {
		t.Fatal("没有共享接口时不得生成共享接管 nat 对象")
	}
	// Interface naming stays restricted to the shared prefixes; a management
	// interface never reaches the layout.
	names := FilterTetherIfaces([]string{"lo", "wlan0", "rmnet_data0", "eth0", "ap0", "usb0", "swlan0", "rndis0", "ncm0"})
	if !equalStrings(names, []string{"ap0", "ncm0", "rndis0", "swlan0", "usb0"}) {
		t.Fatalf("共享接口识别结果不符: %v", names)
	}
}

// Scenario (hybrid + tether, no shared interface): tether is on but no hotspot
// interface exists. Nothing is created — no mangle tether chain and no nat
// chain — the lease records the intent with an empty interface list, and the
// next network event installs the takeover.
func TestV031HybridTetherNoInterfaceIsSafe(t *testing.T) {
	f := newFake() // no shared interface in the default link list
	m, lease := newTetherManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("没有共享接口时 Apply 不得报错: %v", err)
	}
	l, _ := LoadLease(lease)
	if l == nil || !l.Tether || len(l.TetherIfaces) != 0 || !l.Hybrid {
		t.Fatalf("租约应记录混合模式下的共享接管意图: %v", l)
	}
	if l.Owns("4TETHER") || l.Owns("6TETHER") || l.Owns("4TETHERNAT") {
		t.Fatalf("没有接口不得记录共享接管所有权: %v", l.Owned)
	}
	if nat := natOwnChainsOf(f); len(nat) != 0 {
		t.Fatalf("没有接口不得创建 nat 共享接管链: %v", nat)
	}
	if got := natHookLines(f, "PREROUTING"); len(got) != 0 {
		t.Fatalf("没有接口不得写入 nat PREROUTING: %v", got)
	}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() || !st.V4.Nat || !st.V4.TetherNat || !st.V4.Tether || !st.V6.Tether {
		t.Fatalf("没有接口时的状态应正常: %s %+v %v", st.State, st, st.Detail)
	}
	// The hotspot comes up: both the mangle chains and the nat chain appear.
	f.linkOut += linkLine(20, "ap0") + linkLine(21, "usb0")
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("共享接口出现后 Apply: %v", err)
	}
	l, _ = LoadLease(lease)
	if !l.Owns("4TETHER") || !l.Owns("6TETHER") || !l.Owns("4TETHERNAT") {
		t.Fatalf("接口出现后租约应记录全部共享接管所有权: %v", l.Owned)
	}
	if got := natHookLines(f, "PREROUTING"); len(got) != 2 {
		t.Fatalf("nat PREROUTING 应有 2 条共享接管入口: %v", got)
	}
	if got, want := natChainOf(f, ChainTetherNat), TetherNatRules(l.Params()); !equalRules(got, want) {
		t.Fatalf("nat 共享接管链不符: %v", got)
	}
	st, _ = m.Status(ctx())
	if !st.Up() || !st.V4.TetherNat {
		t.Fatalf("接口出现后状态应为 up: %s %+v %v", st.State, st, st.Detail)
	}
	// Every interface goes away again: the nat objects disappear with the
	// mangle ones and nothing else is touched.
	f.linkOut = linkLine(1, "lo") + linkLine(2, "wlan0") + linkLine(3, "rmnet_data0")
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("接口全部消失后 Apply: %v", err)
	}
	l, _ = LoadLease(lease)
	if !l.Tether || len(l.TetherIfaces) != 0 || l.Owns("4TETHERNAT") {
		t.Fatalf("接口消失后租约应只保留意图: %v", l)
	}
	if nat := natOwnChainsOf(f); len(nat) != 0 {
		t.Fatalf("接口消失后不得残留 nat 共享接管链: %v", nat)
	}
	if got := natHookLines(f, "PREROUTING"); len(got) != 0 {
		t.Fatalf("接口消失后 nat PREROUTING 必须为空: %v", got)
	}
	st, _ = m.Status(ctx())
	if !st.Up() || !st.V4.TetherNat {
		t.Fatalf("接口消失后状态应为 up: %s %+v %v", st.State, st, st.Detail)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	noOwnResidue(t, m, f)
}
