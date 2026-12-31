package netrules

import (
	"strings"
	"testing"
)

// TestPartialRollbackRetryClearsOutPrefix covers the LeasePartial retry edge
// regression: the commit fails on the third NSB_OUT rule (xtables
// lock timeout) and the first teardown itself hits a lock timeout on
// `-F NSB_OUT`, so the lease is persisted as LeasePartial with the two-rule
// strict prefix still in NSB_OUT. A later `sb stop` / `sb recover` must still
// be able to prove that prefix is ours and finish the cleanup.
func TestPartialRollbackRetryClearsOutPrefix(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	installCanaries(f, 4, 6)

	p := Params{
		Mark: "0x10000000", Table: 7100, Pref: PrefMin, Port: TProxyPort,
		V4: true, V6: true, Scope: Scope{Kind: ScopeAll},
		LAN4: []string{"192.168.1.0/24"}, LAN6: []string{"fd00:1::/64"},
	}
	rules := OutRules(p, 4)
	if len(rules) < 4 {
		t.Fatalf("NSB_OUT 模型过短: %v", rules)
	}
	third := "iptables -t mangle -A " + ChainOut + " " + strings.Join(rules[2], " ")
	flush := "iptables -t mangle -F " + ChainOut

	// Step 1: the commit fails on the third rule, and the rollback's first
	// attempt to flush NSB_OUT also loses the lock race.
	f.mu.Lock()
	f.lockOn[third] = true
	f.lockOn[flush] = true
	f.mu.Unlock()

	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
		t.Fatal("第 3 条规则与首次回滚都锁超时应失败")
	}
	l1, _ := LoadLease(lease)
	if l1 == nil || l1.State != LeasePartial {
		t.Fatalf("首次回滚失败后租约应停在 LeasePartial，实际 %v", l1)
	}
	// Precondition: the two-rule strict prefix is still in NSB_OUT.
	f.mu.Lock()
	kept := append([][]string{}, f.chains[4][ChainOut]...)
	f.mu.Unlock()
	if len(kept) != 2 {
		t.Fatalf("前置条件失败：NSB_OUT 应保留 2 条严格前缀，实际 %d 条: %v", len(kept), kept)
	}

	// Step 2: the lock is free again; sb stop / sb recover retries the cleanup.
	f.mu.Lock()
	delete(f.lockOn, third)
	delete(f.lockOn, flush)
	f.mu.Unlock()

	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("LeasePartial 重试应能清空前缀链，实际 %v", err)
	}
	if ownedChainPresent(f, 4, ChainOut) {
		t.Fatalf("重试清理后 NSB_OUT 应已删除: %v", f.chains[4][ChainOut])
	}
	noJumpsLeft(t, f, 4, 6)
	if l2, _ := LoadLease(lease); l2 != nil {
		t.Fatalf("重试清理后不应保留租约: %s", l2.Describe())
	}
	assertCanariesIntact(t, f, 4, 6)
	assertNoBuiltinFlush(t, f.writeCommands())

	// A second Remove must be a clean no-op, and the service can be started
	// again afterwards.
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("清理完成后再次 Remove 应为空操作: %v", err)
	}
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("重试清理后应可重新启用: %v", err)
	}
	if st, serr := m.Status(ctx()); serr != nil || !st.Up() {
		t.Fatalf("重新启用后状态应为 up: %v %+v", serr, st)
	}
}
