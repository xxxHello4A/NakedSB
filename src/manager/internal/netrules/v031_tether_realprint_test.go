package netrules

import (
	"testing"
)

// Scenario: real `iptables -S` output prints the implicit "-m tcp"/"-m udp"
// match modules and orders the TPROXY options differently. The whole hybrid +
// tether layout — mangle tether chains of both families, the nat tether chain and
// the nat PREROUTING entries — must verify against exactly that printing, and
// the teardown must accept it as its own content.
func TestV031HybridTetherRealPrintRoundTrip(t *testing.T) {
	f := newFake()
	f.realPrint = true
	f.linkOut = linkListWithShare()
	m, lease := newTetherManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("真机打印格式下 Apply 失败: %v", err)
	}
	// A second, unchanged Apply must be a verified no-op even though the tool
	// prints the rules differently from the model.
	f.calls = nil
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("真机打印格式下无变化 Apply 失败: %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("无变化时不得重写: %v", w)
	}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() || !st.V4.Tether || !st.V4.TetherNat || !st.V6.Tether {
		t.Fatalf("真机打印格式下状态应为 up: %s %+v %v", st.State, st, st.Detail)
	}
	// The printed nat chain carries "-m tcp" for the DNS rule: it is the same
	// rule, not a drift.
	printed := f.printRule(TetherNatRules(Params{Mark: "0x10000000", Port: TProxyPort, Hybrid: true, V4: true,
		Tether: true, TetherIfaces: []string{"ap0"}, LAN4: []string{"192.168.1.0/24"}})[0])
	if ruleIndex([][]string{printed}, "-m tcp") < 0 {
		t.Fatalf("前置条件失败：真实打印应含隐式 -m tcp: %v", printed)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("真机打印格式下撤销失败: %v", err)
	}
	if l, err := LoadLease(lease); err != nil || l != nil {
		t.Fatalf("撤销后不得保留租约: %v %v", l, err)
	}
	noOwnResidue(t, m, f)
}
