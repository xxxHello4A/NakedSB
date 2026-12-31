package netrules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// freshManager builds a manager over the same fake system, lease and proc tree
// with a cold tool lookup cache (a tool that disappears between runs).
func freshManager(m *Manager, f *fakeSystem) *Manager {
	return New(Options{Exec: f, LeasePath: m.leasePath, ProcRoot: m.procRoot,
		CorePID: m.corePID, CoreStart: m.coreStart})
}

// hookCount counts the entry jumps on the fake system (dual stack OUTPUT and
// PREROUTING), the same measure the reconcile check uses.
func hookCount(f *fakeSystem) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.chains[4]["OUTPUT"]) + len(f.chains[4]["PREROUTING"]) +
		len(f.chains[6]["OUTPUT"]) + len(f.chains[6]["PREROUTING"])
}

// Without the xtables toolchain nothing can be read or removed: neither a stop
// nor a scope-off may be downgraded into "clean".
func TestRemoveWithoutXtablesIsUnknown(t *testing.T) {
	t.Run("no-lease", func(t *testing.T) {
		f := newFake()
		f.missing["iptables"] = true
		m, _ := newTestManager(t, f, true)
		f.calls = nil
		err := m.Remove(ctx())
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindUnknown || !ne.Retryable {
			t.Fatalf("找不到 iptables 必须报可重试的 unknown，实际 %v", err)
		}
		if w := f.writeCommands(); len(w) != 0 {
			t.Fatalf("unknown 时不得写入: %v", w)
		}
	})

	t.Run("lease-kept", func(t *testing.T) {
		f := newFake()
		m, lease := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		f.missing["iptables"] = true
		f.calls = nil
		// A fresh manager: the tool lookup cache of the applying one is warm.
		err := freshManager(m, f).Remove(ctx())
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindUnknown {
			t.Fatalf("租约存在但工具缺失必须报 unknown，实际 %v", err)
		}
		if w := f.writeCommands(); len(w) != 0 {
			t.Fatalf("不得写入任何命令: %v", w)
		}
		if l, _ := LoadLease(lease); l == nil {
			t.Fatal("无法撤销时必须保留租约作为证据")
		}
		if hookCount(f) != 6 {
			t.Fatalf("入口不得被改动: %d", hookCount(f))
		}
	})

	t.Run("missing-v6-tool", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		f.missing["ip6tables"] = true
		f.calls = nil
		err := freshManager(m, f).Remove(ctx())
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindUnknown {
			t.Fatalf("IPv6 工具缺失时无法证明该族已清理，实际 %v", err)
		}
	})
}

// An unreadable or unparsable lease is unknown ownership: nothing is deleted and
// no event may act on it.
func TestUnreadableLeaseRefusesRemovalAndInspection(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// Replace the lease with a directory: it can neither be read nor written.
	if err := os.Remove(lease); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lease, 0o700); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	err := m.Remove(ctx())
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindUnknown || ne.Retryable {
		t.Fatalf("租约不可读必须报不可重试的 unknown，实际 %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("所有权不明时不得删除任何对象: %v", w)
	}
	if hookCount(f) != 6 {
		t.Fatalf("入口不得被改动: %d", hookCount(f))
	}

	// The event path sees the same lease as untrusted, so it writes nothing.
	ins, ierr := m.Inspect(ctx())
	if ierr != nil {
		t.Fatalf("Inspect: %v", ierr)
	}
	if ins.Trusted() {
		t.Fatal("租约不可解析时观测不得视为可信")
	}
	if ins.LeaseErr == nil {
		t.Fatal("必须报告租约错误")
	}
	if err := m.ApplyInspected(ctx(), Scope{Kind: ScopeAll}, ins); err == nil {
		t.Fatal("租约不可解析时 ApplyInspected 不得继续")
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("观测与提交都不得写入: %v", w)
	}
}

// A live full-mask mark write is not the bit-preserving write the model asks
// for: it must be detected as damage and must block a flush of the chain.
func TestFullMaskWriteIsDetectedAsDrift(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// Someone replaced the final connmark write with a full-mask write.
	out := f.chains[4][ChainOut]
	idx := ruleIndex(out, "-j CONNMARK --set-xmark "+markSpec("0x10000000"))
	if idx < 0 {
		t.Fatalf("前置条件失败：缺少 connmark 写规则: %v", out)
	}
	out[idx] = []string{"-m", "conntrack", "--ctstate", "NEW", "-j", "CONNMARK", "--set-xmark", "0x10000000/0xffffffff"}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if st.Up() || st.V4.Rules {
		t.Fatalf("全掩码写与保留位写不得视为等价: %s %+v", st.State, st.V4)
	}
	if st.V4.Problem != ProblemDamaged {
		t.Fatalf("应判为 damaged，实际 %s", st.V4.Problem)
	}
	// A repair attempt must not flush a chain it cannot prove.
	f.calls = nil
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
		t.Fatal("链内容与租约不符时 Apply 不得静默成功")
	}
	for _, c := range f.writeCommands() {
		if strings.Contains(c, " -F "+ChainOut) || strings.Contains(c, " -X "+ChainOut) {
			t.Fatalf("不得清空/删除内容不明的自有链: %s", c)
		}
	}
	if l, _ := LoadLease(lease); l == nil {
		t.Fatal("失败必须保留租约")
	}
}

// The full event path from the network layer: one inspection per event, zero
// writes when nothing changed, and exactly the LAN block (two writes on IPv4
// only) when the connected subnet changed.
func TestInspectAndApplyInspectedEventBudget(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	hooks := hookCount(f)
	if hooks != 6 {
		t.Fatalf("前置条件失败：入口应为 6 条: %d", hooks)
	}

	// --- event 1: unchanged shape → 14 reads, zero writes.
	f.calls = nil
	m.ResetCounters()
	ins, err := m.Inspect(ctx())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if !ins.Trusted() || !ins.ShapeKnown() || ins.Status == nil || !ins.Status.Up() {
		t.Fatalf("无变化事件必须得到可信且健康的观测: %+v", ins.Probe)
	}
	if m.Writes() != 0 {
		t.Fatalf("无变化事件不得写入: %d %v", m.Writes(), m.WriteLog())
	}
	if r := m.Reads(); r != 14 {
		t.Fatalf("无变化事件应只读 14 次（预检 12 + 复验路由表 2），实际 %d: %v", r, f.calls)
	}
	for _, want := range []string{"iptables -t mangle -S", "ip6tables -t mangle -S", "ip -4 rule show", "ip -6 rule show"} {
		if n := countCalls(f, want); n != 1 {
			t.Fatalf("%q 在一次事件中应只读一次，实际 %d: %v", want, n, f.calls)
		}
	}

	// --- event 2: connected subnet changed → the LAN block only, 2 writes.
	f.addrOut[4] = "1: lo    inet 127.0.0.1/8 scope host lo\n" +
		"2: wlan0    inet 192.168.2.5/24 brd 192.168.2.255 scope global wlan0\n"
	f.calls = nil
	m.ResetCounters()
	ins, err = m.Inspect(ctx())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if !ins.Trusted() || !ins.Status.Up() {
		t.Fatalf("换网段前规则仍与旧租约一致，应为 up: %+v", ins.Status)
	}
	if ins.Lease == nil || len(ins.Lease.LAN4) != 1 || ins.Lease.LAN4[0] != "192.168.1.0/24" {
		t.Fatalf("租约应仍记录旧网段: %+v", ins.Lease)
	}
	if err := m.ApplyInspected(ctx(), Scope{Kind: ScopeAll}, ins); err != nil {
		t.Fatalf("ApplyInspected: %v", err)
	}
	writes := f.writeCommands()
	if len(writes) != 2 {
		t.Fatalf("换网段应只写 2 条命令，实际 %d: %v", len(writes), writes)
	}
	if !strings.Contains(writes[0], "iptables -t mangle -I "+ChainOut+" ") ||
		!strings.Contains(writes[1], "iptables -t mangle -D "+ChainOut+" -d 192.168.1.0/24 -j RETURN") {
		t.Fatalf("写入应只有新例外的插入与旧例外的删除: %v", writes)
	}
	if r := m.Reads(); r > 15 {
		t.Fatalf("换网段事件的读预算超限（预检+复验 14 + 写后复读 1）: %d: %v", r, f.calls)
	}
	if hookCount(f) != hooks {
		t.Fatalf("入口规则必须保留: %d -> %d", hooks, hookCount(f))
	}
	st, err := m.Status(ctx())
	if err != nil || !st.Up() {
		t.Fatalf("增量更新后应为 up: %v %+v", err, st)
	}
	l, err := LoadLease(lease)
	if err != nil || l == nil || len(l.LAN4) != 1 || l.LAN4[0] != "192.168.2.0/24" {
		t.Fatalf("租约应记录新网段: %v %v", l, err)
	}
	if len(l.LAN6) != 1 || l.LAN6[0] != "fd00:1::/64" {
		t.Fatalf("未变化的 IPv6 网段不得被改写: %v", l.LAN6)
	}

	// --- event 3: unreadable RPDB → unknown observation, no status, no writes.
	f.failOn["ip -4 rule show"] = 1
	f.calls = nil
	m.ResetCounters()
	ins, err = m.Inspect(ctx())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if ins.Trusted() || ins.ShapeKnown() {
		t.Fatal("查询失败时观测不得视为可信")
	}
	if ins.Status != nil {
		t.Fatal("未知预检不得继续给出状态结论")
	}
	if ins.Probe == nil || ins.Probe.State != "unknown" || len(ins.Probe.LAN4) != 0 {
		t.Fatalf("预检应为 unknown 且不携带局域网: %+v", ins.Probe)
	}
	if m.Writes() != 0 {
		t.Fatalf("未知事件不得写入: %d %v", m.Writes(), m.WriteLog())
	}
	if r := m.Reads(); r > 10 {
		t.Fatalf("未知事件应在预检处停止，读预算超限: %d: %v", r, f.calls)
	}
	if hookCount(f) != hooks {
		t.Fatalf("查询失败不得改动入口: %d -> %d", hooks, hookCount(f))
	}
	if l2, _ := LoadLease(lease); l2 == nil || l2.LAN4[0] != "192.168.2.0/24" {
		t.Fatalf("查询失败不得改动租约: %v", l2)
	}
	// Even a trusted probe must be refused if the caller could not observe the shape.
	delete(f.failOn, "ip -4 rule show")
	if err := m.ApplyInspected(ctx(), Scope{Kind: ScopeAll}, &Inspection{}); err == nil {
		t.Fatal("缺少可信预检时 ApplyInspected 必须拒绝")
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("拒绝时不得写入: %v", w)
	}
}

// OwnedReady is the strict listener verdict: pid, start time and every inode.
func TestOwnedReadyStrict(t *testing.T) {
	f := newFake()
	m, _ := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !m.OwnedReady(true, true) {
		t.Fatal("归属可证明时应为 true")
	}
	if m.OwnedReady(false, false) {
		t.Fatal("未请求任何族时不得判为 true")
	}
	// A recycled pid (same number, different start time) proves nothing.
	stat := filepath.Join(m.procRoot, "4242", "stat")
	orig, err := os.ReadFile(stat)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stat, []byte(fakeStat(fakeCorePID, fakeCoreTicks+1)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if m.OwnedReady(true, true) {
		t.Fatal("启动时间不匹配时必须为 false")
	}
	if err := os.WriteFile(stat, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	// A foreign socket on the port proves the port is not ours.
	setProcNet(t, m.procRoot, "net/tcp", "9999")
	if m.OwnedReady(true, true) {
		t.Fatal("端口上存在非核心 socket 时必须为 false")
	}
	setProcNet(t, m.procRoot, "net/tcp", fakeTCPInode)
	if !m.OwnedReady(true, true) {
		t.Fatal("恢复后应为 true")
	}
	// A missing listener is never ready.
	if err := removeFile(m.procRoot, "net/udp6"); err != nil {
		t.Fatal(err)
	}
	if m.OwnedReady(true, true) {
		t.Fatal("缺少 IPv6 UDP 监听时必须为 false")
	}
	if !m.OwnedReady(true, false) {
		t.Fatal("只核验 IPv4 时仍应为 true")
	}
}
