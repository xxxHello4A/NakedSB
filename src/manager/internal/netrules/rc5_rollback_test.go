package netrules

import (
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// builtinChains are the system chains the manager reads and jumps from, but
// must never flush or delete.
var builtinChains = []string{"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"}

// canaryRule is a foreign rule installed at the end of every builtin chain: as
// long as it survives, no system chain was flushed by a rollback or a teardown.
var canaryRule = []string{"-m", "comment", "--comment", "nsb-canary", "-j", "ACCEPT"}

// installCanaries appends the canary rule to every builtin chain of the listed
// families, so any flush of a system chain becomes visible.
func installCanaries(f *fakeSystem, vers ...int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ver := range vers {
		for _, c := range builtinChains {
			f.chains[ver][c] = append(append([][]string{}, f.chains[ver][c]...), append([]string{}, canaryRule...))
		}
	}
}

// assertCanariesIntact fails when a builtin chain lost content, i.e. a system
// chain was flushed or rewritten instead of having our jumps removed one by one.
func assertCanariesIntact(t *testing.T, f *fakeSystem, vers ...int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ver := range vers {
		for _, c := range builtinChains {
			found := false
			for _, r := range f.chains[ver][c] {
				if strings.Join(r, " ") == strings.Join(canaryRule, " ") {
					found = true
				}
			}
			if !found {
				t.Fatalf("v%d 系统链 %s 被 flush（哨兵规则已丢失）: %v", ver, c, f.chains[ver][c])
			}
		}
	}
}

// assertNoBuiltinFlush fails when any issued write flushed or deleted a builtin
// chain, regardless of who asked for it.
func assertNoBuiltinFlush(t *testing.T, writes []string) {
	t.Helper()
	for _, w := range writes {
		for _, c := range builtinChains {
			if strings.Contains(w, " -F "+c) || strings.Contains(w, " -X "+c) {
				t.Fatalf("系统链被 flush/删除: %s", w)
			}
		}
	}
}

// assertPerObjectWrites proves the write journal still records exactly what was
// issued: one argv per object, in order, with no batched commit (no
// iptables-restore style multi-rule write) and a bounded ring. base is the
// index in the raw write list where the manager's counters were last reset.
func assertPerObjectWrites(t *testing.T, m *Manager, f *fakeSystem, base int) {
	t.Helper()
	raw := f.rawWriteCommands()[base:]
	if len(raw) == 0 {
		t.Fatal("期望发生逐对象写入，实际没有任何写命令")
	}
	if int64(len(raw)) != m.Writes() {
		t.Fatalf("写计数 %d 与真实写入 %d 不符", m.Writes(), len(raw))
	}
	log := m.WriteLog()
	want := len(raw)
	if want > WriteLogCap {
		want = WriteLogCap
	}
	if len(log) != want {
		t.Fatalf("写日志长度应为 %d，实际 %d", want, len(log))
	}
	for i := 0; i < want; i++ {
		got := log[i]
		if got != raw[len(raw)-want+i] {
			t.Fatalf("写日志第 %d 条不符: %q != %q", i, got, raw[len(raw)-want+i])
		}
		if strings.Contains(got, "\n") {
			t.Fatalf("一条写记录不得包含多条规则（禁止批量提交）: %q", got)
		}
		if !strings.HasPrefix(got, "iptables ") && !strings.HasPrefix(got, "ip6tables ") && !strings.HasPrefix(got, "ip ") {
			t.Fatalf("写日志出现未知工具: %q", got)
		}
	}
	// No batched commit path may ever be reached.
	for _, c := range f.calls {
		if strings.Contains(c, "restore") || strings.Contains(c, "iptables-save") || strings.Contains(c, "--noflush") {
			t.Fatalf("不得引入批量提交: %s", c)
		}
	}
}

// ownedChainPresent reports whether one of our chains still exists in a family.
func ownedChainPresent(f *fakeSystem, ver int, chain string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.chains[ver][chain]
	return ok
}

// noJumpsLeft fails when a builtin chain still jumps into one of our chains.
func noJumpsLeft(t *testing.T, f *fakeSystem, vers ...int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ver := range vers {
		for _, c := range builtinChains {
			for _, r := range f.chains[ver][c] {
				switch jumpTarget(r) {
				case ChainOut, ChainPre, ChainUID:
					t.Fatalf("v%d %s 仍有遗留跳转: %s", ver, c, ruleLine(c, r))
				}
			}
		}
	}
}

// ourJumps counts only the entry jumps into our own chains, so the canary rules
// installed in the builtin chains do not disturb the count.
func ourJumps(f *fakeSystem) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, ver := range []int{4, 6} {
		for _, c := range builtinChains {
			for _, r := range f.chains[ver][c] {
				switch jumpTarget(r) {
				case ChainOut, ChainPre, ChainUID:
					n++
				}
			}
		}
	}
	return n
}

// ---------------------------------------------------------------------------
// P0 a) A commit that dies on the third NSB_OUT rule leaves a strict prefix of
// the model. The rollback must be able to drop the chain (before this fix the
// teardown-side model check refused it because the chain was "too short").
// ---------------------------------------------------------------------------

func TestRollbackClearsNSBOutAfterLockTimeoutOnThirdOutRule(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	installCanaries(f, 4, 6)

	// The third rule of the NSB_OUT model: mark-independent, so it is the same
	// command for whatever mark the probe picked.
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

	f.mu.Lock()
	f.lockOn[third] = true
	f.mu.Unlock()

	err := m.Apply(ctx(), Scope{Kind: ScopeAll})
	if err == nil {
		t.Fatal("在 OutRules 第 3 条上丢失 xtables 锁时必须失败")
	}
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindUnknown || !ne.Retryable {
		t.Fatalf("锁超时应报可重试的 unknown，实际 %v", err)
	}
	if !strings.Contains(ne.Cause, "xtables 锁") {
		t.Fatalf("原因应指明 xtables 锁: %s", ne.Cause)
	}
	if !strings.Contains(err.Error(), "-A "+ChainOut+" "+strings.Join(rules[2], " ")) {
		t.Fatalf("错误应指向失败的第三条规则 %q，实际 %v", third, err)
	}
	// 1. The lock really hit the third rule: the first two were written.
	if n := countCalls(f, third); n != 1 {
		t.Fatalf("第三条规则应被尝试写入 1 次，实际 %d", n)
	}
	// 2. The rollback completed: both owned chains are gone, in both families.
	for _, ver := range []int{4, 6} {
		for _, chain := range []string{ChainOut, ChainPre, ChainUID} {
			if ownedChainPresent(f, ver, chain) {
				t.Fatalf("v%d 回退后不应残留 %s: %v", ver, chain, f.chains[ver][chain])
			}
		}
	}
	noJumpsLeft(t, f, 4, 6)
	// 3. The drop went through the per-object flush+delete of NSB_OUT, which is
	//    only possible when the strict prefix was accepted as ours.
	writes := f.writeCommands()
	var flushIdx, delIdx = -1, -1
	for i, w := range writes {
		if w == "iptables -t mangle -F "+ChainOut {
			flushIdx = i
		}
		if w == "iptables -t mangle -X "+ChainOut {
			delIdx = i
		}
	}
	if flushIdx < 0 || delIdx < 0 || delIdx < flushIdx {
		t.Fatalf("NSB_OUT 应被逐条 flush 后删除，实际写入: %v", writes)
	}
	// 4. No lease residue, no system chain flushed.
	if l, _ := LoadLease(lease); l != nil {
		t.Fatalf("回退后不应保留租约: %s", l.Describe())
	}
	assertNoBuiltinFlush(t, writes)
	assertCanariesIntact(t, f, 4, 6)
	// 5. Write budget semantics: every object is written and journalled alone.
	assertPerObjectWrites(t, m, f, 0)

	// 6. Nothing was damaged: once the lock is free the same commit succeeds.
	f.mu.Lock()
	delete(f.lockOn, third)
	f.mu.Unlock()
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("锁恢复后应可重新启用: %v", err)
	}
	if st, serr := m.Status(ctx()); serr != nil || !st.Up() {
		t.Fatalf("重新启用后应为 up: %v %+v", serr, st)
	}
	assertCanariesIntact(t, f, 4, 6)
	assertPerObjectWrites(t, m, f, 0)
}

// ---------------------------------------------------------------------------
// P0 b) A failed incremental LAN update leaves the new block inserted next to
// the old one, so NSB_OUT is longer than the lease model. Remove must still be
// able to clear it (before this fix the "chain longer than the model" guard
// refused, and the teardown could never complete).
// ---------------------------------------------------------------------------

func TestRemoveClearsMixedLANBlockAfterIncrementalFailure(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	installCanaries(f, 4, 6)

	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l0, _ := LoadLease(lease)
	if l0 == nil || len(l0.LAN4) != 1 || l0.LAN4[0] != "192.168.1.0/24" {
		t.Fatalf("前置条件失败，租约应记录旧网段: %v", l0)
	}
	outLen := len(f.chains[4][ChainOut])

	// The network moved: the incremental path inserts the new LAN block first
	// and deletes the old one afterwards. Kill the delete.
	f.mu.Lock()
	f.addrOut[4] = "1: lo    inet 127.0.0.1/8 scope host lo\n" +
		"2: wlan0    inet 192.168.2.5/24 brd 192.168.2.255 scope global wlan0\n"
	const delOld = "iptables -t mangle -D " + ChainOut + " -d 192.168.1.0/24 -j RETURN"
	f.lockOn[delOld] = true
	f.mu.Unlock()

	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
		t.Fatal("删除旧局域网例外失败时增量更新必须报错")
	}
	// Precondition: both LAN blocks are in the chain, so it is longer than the
	// model the lease can describe.
	f.mu.Lock()
	mixed := append([][]string{}, f.chains[4][ChainOut]...)
	f.mu.Unlock()
	if len(mixed) != outLen+1 {
		t.Fatalf("新旧局域网例外应同时存在（%d 条），实际 %d 条: %v", outLen+1, len(mixed), mixed)
	}
	if ruleIndex(mixed, "-d 192.168.2.0/24 -j RETURN") < 0 || ruleIndex(mixed, "-d 192.168.1.0/24 -j RETURN") < 0 {
		t.Fatalf("前置条件失败，链中应同时含新旧局域网例外: %v", mixed)
	}
	if l1, _ := LoadLease(lease); l1 == nil || l1.LAN4[0] != "192.168.1.0/24" || l1.State != LeaseActive {
		t.Fatalf("失败的增量更新必须回退租约记录: %v", l1)
	}
	if hooks := ourJumps(f); hooks != 6 {
		t.Fatalf("增量更新失败不得改动入口，实际 %d 个跳转", hooks)
	}

	// Now stop the takeover: the mixed chain must be provably ours (prefix,
	// LAN-shaped middle block, suffix) and removable.
	f.mu.Lock()
	delete(f.lockOn, delOld)
	f.mu.Unlock()
	base := len(f.rawWriteCommands())
	m.ResetCounters()

	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("新旧 LAN 混合的 NSB_OUT 必须能安全清空，实际 %v", err)
	}
	writes := f.writeCommands()
	// 1. NSB_OUT was dropped (flush then delete), never half-cleaned.
	var flushIdx, delIdx = -1, -1
	for i, w := range writes {
		if w == "iptables -t mangle -F "+ChainOut {
			flushIdx = i
		}
		if w == "iptables -t mangle -X "+ChainOut {
			delIdx = i
		}
	}
	if flushIdx < 0 || delIdx < 0 || delIdx < flushIdx {
		t.Fatalf("NSB_OUT 应被逐条 flush 后删除，实际写入: %v", writes)
	}
	// 2. Nothing of ours is left in either family.
	for _, ver := range []int{4, 6} {
		for _, chain := range []string{ChainOut, ChainPre, ChainUID} {
			if ownedChainPresent(f, ver, chain) {
				t.Fatalf("v%d 撤销后不应残留 %s: %v", ver, chain, f.chains[ver][chain])
			}
		}
	}
	noJumpsLeft(t, f, 4, 6)
	if hooks := ourJumps(f); hooks != 0 {
		t.Fatalf("撤销后不应残留跳转，实际 %d", hooks)
	}
	// 3. No lease, no system chain flushed, write journal intact.
	if l, _ := LoadLease(lease); l != nil {
		t.Fatalf("撤销后不应保留租约: %s", l.Describe())
	}
	assertNoBuiltinFlush(t, writes)
	assertCanariesIntact(t, f, 4, 6)
	assertPerObjectWrites(t, m, f, base)
	// 4. A second Remove is a clean no-op: the residue check proves absence.
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("清理完成后再次 Remove 应为无残留的空操作: %v", err)
	}
	if st, serr := m.Status(ctx()); serr != nil || st.State != "down" {
		t.Fatalf("撤销后状态应为 down: %v %+v", serr, st)
	}
}

// ---------------------------------------------------------------------------
// The fix must not loosen the other owned chains: NSB_PRE and NSB_UID have no
// dynamic block, so content longer than the lease model is still refused.
// ---------------------------------------------------------------------------

func TestNonOutChainsStillRefuseChainLongerThanModel(t *testing.T) {
	for _, tc := range []struct {
		name  string
		scope Scope
		chain string
		extra []string
	}{
		{"pre", Scope{Kind: ScopeAll}, ChainPre, []string{"-d", "203.0.113.0/24", "-j", "ACCEPT"}},
		{"uid", Scope{Kind: ScopeUID, UIDs: []int{10001}}, ChainUID, []string{"-m", "owner", "--uid-owner", "10999", "-j", ChainOut}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			m, lease := newTestManager(t, f, true)
			if err := m.Apply(ctx(), tc.scope); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			// An external actor extends the chain beyond the lease model.
			f.mu.Lock()
			f.chains[4][tc.chain] = append(f.chains[4][tc.chain], append([]string{}, tc.extra...))
			f.mu.Unlock()

			err := m.Remove(ctx())
			ne, ok := err.(*Error)
			if !ok || ne.Kind != KindVerify {
				t.Fatalf("%s 超过租约长度的内容必须拒绝清空，实际 %v", tc.chain, err)
			}
			if !strings.Contains(err.Error(), "自有链内容与租约不符") {
				t.Fatalf("原因应为自有链内容与租约不符: %v", err)
			}
			for _, c := range f.writeCommands() {
				if strings.Contains(c, "-F "+tc.chain) || strings.Contains(c, "-X "+tc.chain) {
					t.Fatalf("%s 含外部规则时不得清空/删除: %s", tc.chain, c)
				}
			}
			// The lease keeps the ownership of the chain that could not be
			// proven, so a human can finish the job.
			if l, _ := LoadLease(lease); l == nil || !l.Owns("4"+strings.TrimPrefix(tc.chain, "NSB_")) {
				t.Fatalf("失败后必须保留该链的所有权: %v", l)
			}
		})
	}
}
