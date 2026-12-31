package netrules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// listenerRows rewrites one /proc/net file of the fake tree with a custom inode.
func setProcNet(t *testing.T, root, rel, inode string) {
	t.Helper()
	state := "0A"
	if strings.Contains(rel, "udp") {
		state = "07"
	}
	addr := "0100007F:1ED5"
	if strings.HasSuffix(rel, "6") {
		addr = "00000000000000000000000001000000:1ED5"
	}
	content := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: " + addr + " 00000000:0000 " + state + " 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 1 0000000000000000 100 0 0 10 0\n"
	if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Item 3: a listener on 7893 is only healthy when it belongs to the current core
// (pid + start time + socket inode). Ownership that cannot be proven is unknown.
func TestListenerOwnershipEnforced(t *testing.T) {
	t.Run("owned", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		st, err := m.Status(ctx())
		if err != nil || !st.Up() {
			t.Fatalf("归属可验证时应为 up: %s %v", st.State, st.Detail)
		}
		if st.V4.Listener.Ownership != OwnerCore || !st.V4.Listener.TCPOwned || !st.V4.Listener.UDPOwned {
			t.Fatalf("监听归属应为 owned: %+v", st.V4.Listener)
		}
		if st.V6.Listener.Ownership != OwnerCore {
			t.Fatalf("v6 监听归属应为 owned: %+v", st.V6.Listener)
		}
	})

	t.Run("foreign-socket", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// Some other process now owns the TCP listener on 7893.
		setProcNet(t, m.procRoot, "net/tcp", "9999")
		st, err := m.Status(ctx())
		if err != nil {
			t.Fatal(err)
		}
		if st.Up() {
			t.Fatal("7893 被其它进程占用时不得报正常")
		}
		if st.State != "partial" {
			t.Fatalf("状态应为 partial，实际 %s", st.State)
		}
		if st.V4.Listener.Ownership != OwnerForeign || st.V4.Listener.TCPOwned {
			t.Fatalf("应判定为 foreign: %+v", st.V4.Listener)
		}
		if st.V4.Problem != ProblemConflict {
			t.Fatalf("外部监听应为 conflict，实际 %s", st.V4.Problem)
		}
		if !strings.Contains(strings.Join(st.V4.Detail, " "), "9989") &&
			!strings.Contains(strings.Join(st.V4.Detail, " "), "9999") {
			t.Fatalf("细节应包含外部 inode: %v", st.V4.Detail)
		}
		// Readiness (sockets present) is not ownership: waiting still works.
		if !m.ListenersReady(true, true) {
			t.Fatal("监听已存在时应判定就绪（就绪不等于归属）")
		}
	})

	t.Run("core-not-running", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// The core is gone (or its pid is not readable): ownership is unknown.
		if err := os.RemoveAll(filepath.Join(m.procRoot, "4242")); err != nil {
			t.Fatal(err)
		}
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.Listener.Ownership != OwnerUnknown {
			t.Fatalf("核心进程不可用时归属必须为 unknown: %+v state=%s", st.V4.Listener, st.State)
		}
		if st.V4.Problem != ProblemUnknown || !strings.Contains(strings.Join(st.V4.Detail, " "), "无法核验监听归属") {
			t.Fatalf("应为 unknown 且说明原因: %s %v", st.V4.Problem, st.V4.Detail)
		}
		if !m.ListenersReady(true, true) {
			t.Fatal("就绪检查仍应看到监听存在")
		}
	})

	t.Run("pid-reused", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// Same pid, different start time: the pid was recycled, so the sockets
		// of that process prove nothing about the core.
		stat := filepath.Join(m.procRoot, "4242", "stat")
		if err := os.WriteFile(stat, []byte(fakeStat(fakeCorePID, fakeCoreTicks+5000)+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.Listener.Ownership != OwnerUnknown {
			t.Fatalf("启动时间不匹配必须为 unknown: %+v state=%s", st.V4.Listener, st.State)
		}
		if !strings.Contains(st.V4.Listener.Detail, "启动时间") {
			t.Fatalf("细节应说明启动时间不匹配: %s", st.V4.Listener.Detail)
		}
	})

	t.Run("lease-without-core-identity", func(t *testing.T) {
		// A manager that only knows the pid (no CoreStart hook): the identity the
		// lease recorded at commit time is what listener ownership is checked
		// against, so the lease must carry it.
		f := newFake()
		lease := filepath.Join(t.TempDir(), "netrules-lease.json")
		root := procRoot(t, true)
		m := New(Options{
			Exec: f, LeasePath: lease, ProcRoot: root,
			CorePID: func() int { return fakeCorePID },
		})
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		l, err := LoadLease(lease)
		if err != nil || l == nil {
			t.Fatalf("租约缺失: %v", err)
		}
		if l.CoreStartTicks != fakeCoreTicks {
			t.Fatalf("租约应记录核心启动时间: %d", l.CoreStartTicks)
		}
		if st, _ := m.Status(ctx()); !st.Up() {
			t.Fatalf("租约记录了核心身份后应为 up: %s %v", st.State, st.Detail)
		}
		// An old lease that predates the identity record cannot prove anything.
		l.CoreStartTicks = 0
		if err := l.Save(lease); err != nil {
			t.Fatal(err)
		}
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.Listener.Ownership != OwnerUnknown {
			t.Fatalf("缺少核心启动时间时必须为 unknown: %+v state=%s", st.V4.Listener, st.State)
		}
		if !strings.Contains(st.V4.Listener.Detail, "启动时间") {
			t.Fatalf("细节应说明缺少启动时间: %s", st.V4.Listener.Detail)
		}
	})

	t.Run("no-core-pid", func(t *testing.T) {
		f := newFake()
		root := procRoot(t, true)
		m := New(Options{Exec: f, LeasePath: filepath.Join(t.TempDir(), "l.json"), ProcRoot: root})
		rep := m.listenerReport(4, fakeCoreTicks, false)
		if rep.OK() {
			t.Fatalf("没有核心 pid 时不得判为归属正常: %+v", rep)
		}
		if rep.Ownership != OwnerUnknown {
			t.Fatalf("归属应为 unknown: %+v", rep)
		}
	})
}

// Item 4: with the lease gone but rules still in place, Remove must not claim
// success: the read-only residue check reports an orphan that needs a human and
// nothing is deleted.
func TestStopCleansOrphanRulesWithoutLease(t *testing.T) {
	t.Run("chains-and-hooks", func(t *testing.T) {
		f := newFake()
		m, lease := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if err := os.Remove(lease); err != nil {
			t.Fatalf("删除租约: %v", err)
		}
		f.calls = nil
		err := m.Remove(ctx())
		if err == nil {
			t.Fatal("租约丢失但规则仍在时 Remove 不得返回成功")
		}
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindOrphan {
			t.Fatalf("应返回 orphan 错误，实际 %v", err)
		}
		if ne.Retryable {
			t.Fatal("orphan 需人工处理，不应标记为可重试")
		}
		detail := strings.Join(ne.Detail, " | ")
		for _, want := range []string{"残留自有链", ChainOut, "残留跳转"} {
			if !strings.Contains(detail, want) {
				t.Errorf("残留明细应包含 %q: %s", want, detail)
			}
		}
		if w := f.writeCommands(); len(w) != 0 {
			t.Fatalf("所有权不明时不得删除任何对象: %v", w)
		}
		if len(f.chains[4][ChainOut]) == 0 || len(f.chains[4]["OUTPUT"]) == 0 {
			t.Fatal("残留对象被改动")
		}
	})

	t.Run("rpdb-only", func(t *testing.T) {
		f := newFake()
		m, lease := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// Simulate a half-cleaned system: chains and hooks are gone, only the
		// RPDB rule and the routing entry are left, and the lease is lost.
		for _, ver := range []int{4, 6} {
			delete(f.chains[ver], ChainOut)
			delete(f.chains[ver], ChainPre)
			f.chains[ver]["OUTPUT"] = nil
			f.chains[ver]["PREROUTING"] = nil
		}
		if err := os.Remove(lease); err != nil {
			t.Fatal(err)
		}
		f.calls = nil
		err := m.Remove(ctx())
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindOrphan {
			t.Fatalf("残留 RPDB/路由必须报 orphan，实际 %v", err)
		}
		detail := strings.Join(ne.Detail, " | ")
		if !strings.Contains(detail, "残留 RPDB 规则") || !strings.Contains(detail, "路由表 7100 仍有条目") {
			t.Fatalf("残留明细应包含 RPDB 与路由: %s", detail)
		}
		if w := f.writeCommands(); len(w) != 0 {
			t.Fatalf("不得写入任何命令: %v", w)
		}
	})

	t.Run("nothing-installed", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		f.calls = nil
		if err := m.Remove(ctx()); err != nil {
			t.Fatalf("无租约且无残留时应成功: %v", err)
		}
		if w := f.writeCommands(); len(w) != 0 {
			t.Fatalf("无残留时不得写入: %v", w)
		}
	})
}

// Item 5: an unknown OUTPUT/PREROUTING jump is a conflict and can never be
// reported as up, even when every other object checks out.
func TestForeignJumpMarksPartial(t *testing.T) {
	t.Run("unknown-output-jump", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		f.chains[4]["OUTPUT"] = append(f.chains[4]["OUTPUT"], []string{"-d", "203.0.113.0/24", "-j", ChainOut})
		st, err := m.Status(ctx())
		if err != nil {
			t.Fatal(err)
		}
		if st.Up() || st.State == "up" {
			t.Fatal("未知跳转时不得报 up")
		}
		if st.State != "partial" {
			t.Fatalf("状态应为 partial，实际 %s", st.State)
		}
		if st.V4.Hooks {
			t.Fatal("未知跳转必须使 Hooks 为 false")
		}
		if st.V4.Problem != ProblemConflict {
			t.Fatalf("未知跳转应为 conflict，实际 %s", st.V4.Problem)
		}
		if !strings.Contains(strings.Join(st.V4.Detail, " "), "未知跳转") {
			t.Fatalf("细节应说明未知跳转: %v", st.V4.Detail)
		}
		if !st.V6.OK() {
			t.Errorf("v6 未受损却被判为异常: %+v", st.V6)
		}
	})

	t.Run("unknown-prerouting-jump", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// A jump into our chain without the expected mark match is foreign.
		f.chains[4]["PREROUTING"] = append(f.chains[4]["PREROUTING"], []string{"-i", "lo", "-j", ChainPre})
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.Hooks {
			t.Fatalf("PREROUTING 未知跳转必须使 Hooks 为 false: %+v", st.V4)
		}
		if st.V4.Problem != ProblemConflict {
			t.Fatalf("应为 conflict: %s", st.V4.Problem)
		}
		if !strings.Contains(strings.Join(st.V4.Detail, " "), "PREROUTING 出现未知跳转") {
			t.Fatalf("细节应说明未知跳转: %v", st.V4.Detail)
		}
	})

	t.Run("duplicate-prerouting-jump", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		f.chains[4]["PREROUTING"] = append(f.chains[4]["PREROUTING"],
			[]string{"-i", "lo", "-m", "mark", "--mark", "0x10000000/0x10000000", "-j", ChainPre})
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.Hooks {
			t.Fatalf("PREROUTING 重复跳转必须使 Hooks 为 false: %+v", st.V4)
		}
		if st.V4.Problem != ProblemDamaged {
			t.Fatalf("重复跳转应为 damaged: %s", st.V4.Problem)
		}
	})

	t.Run("duplicate-output-jump", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		f.chains[4]["OUTPUT"] = append(f.chains[4]["OUTPUT"], []string{"-p", "tcp", "-j", ChainOut})
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.Hooks {
			t.Fatalf("入口数量异常必须使 Hooks 为 false: %+v", st.V4)
		}
		if st.V4.Problem != ProblemDamaged {
			t.Fatalf("重复跳转应为 damaged，实际 %s", st.V4.Problem)
		}
	})

	t.Run("swapped-output-jumps", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		out := f.chains[4]["OUTPUT"]
		if len(out) != 2 {
			t.Fatalf("OUTPUT 应有两条跳转: %v", out)
		}
		out[0], out[1] = out[1], out[0]
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.Hooks {
			t.Fatalf("跳转顺序异常必须使 Hooks 为 false: %+v", st.V4)
		}
		if !strings.Contains(strings.Join(st.V4.Detail, " "), "顺序异常") {
			t.Fatalf("细节应说明顺序异常: %v", st.V4.Detail)
		}
	})
}

// Item 6: fwmark mask drift is a defect. Value, mask, pref, table, route and the
// takeover scope are all part of the verification.
func TestFwMaskDriftDetected(t *testing.T) {
	// setup applies the data plane and returns the manager, the fake and the
	// index of our RPDB rule on family 4.
	setup := func(t *testing.T) (*Manager, *fakeSystem, string, int, fakeRule) {
		t.Helper()
		f := newFake()
		m, lease := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if st, _ := m.Status(ctx()); !st.Up() {
			t.Fatalf("前置条件失败: %s %v", st.State, st.Detail)
		}
		index := -1
		for i, r := range f.ipRules[4] {
			if r.Table == 7100 {
				index = i
			}
		}
		if index < 0 {
			t.Fatalf("缺少自有 RPDB 规则: %+v", f.ipRules[4])
		}
		return m, f, lease, index, f.ipRules[4][index]
	}

	t.Run("mask-drift", func(t *testing.T) {
		m, f, _, index, orig := setup(t)
		f.ipRules[4][index] = fakeRule{Pref: orig.Pref, Mark: orig.Mark, Mask: 0x30000000, Table: orig.Table}
		st, err := m.Status(ctx())
		if err != nil {
			t.Fatal(err)
		}
		if st.Up() || st.State != "partial" {
			t.Fatalf("掩码漂移必须判为 partial，实际 %s", st.State)
		}
		if st.V4.RPDB {
			t.Fatal("掩码漂移时 RPDB 不得为 true")
		}
		if st.V4.Problem != ProblemDamaged {
			t.Fatalf("掩码漂移应为 damaged，实际 %s", st.V4.Problem)
		}
		detail := strings.Join(st.V4.Detail, " ")
		if !strings.Contains(detail, "掩码漂移") || !strings.Contains(detail, "0x30000000") {
			t.Fatalf("细节应说明掩码漂移与期望值: %s", detail)
		}
		// The drifted rule is no longer treated as ours: Apply must not silently
		// reuse or delete it, it has to fail and leave recovery to a human.
		f.calls = nil
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
			t.Fatal("掩码漂移时 Apply 不得静默成功")
		}
		for _, c := range f.writeCommands() {
			if strings.Contains(c, "rule del") {
				t.Fatalf("所有权不明的 RPDB 规则不得被删除: %s", c)
			}
		}
		if f.ipRules[4][index].Mask != 0x30000000 || f.ipRules[4][index].Mark != orig.Mark {
			t.Fatalf("漂移的 RPDB 规则被改动: %+v", f.ipRules[4][index])
		}
	})

	t.Run("value-drift", func(t *testing.T) {
		m, f, _, index, orig := setup(t)
		f.ipRules[4][index] = fakeRule{Pref: orig.Pref, Mark: 0x40000000, Table: orig.Table}
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.RPDB || st.V4.Problem != ProblemDamaged {
			t.Fatalf("fwmark 值漂移必须判为 damaged: %+v", st.V4)
		}
		if !strings.Contains(strings.Join(st.V4.Detail, " "), "值与租约不符") {
			t.Fatalf("细节应说明值不符: %v", st.V4.Detail)
		}
	})

	t.Run("missing-fwmark", func(t *testing.T) {
		m, f, _, index, orig := setup(t)
		f.ipRules[4][index] = fakeRule{Pref: orig.Pref, Table: orig.Table, Other: "from all lookup 7100"}
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.RPDB || st.V4.Problem != ProblemDamaged {
			t.Fatalf("缺少 fwmark 必须判为 damaged: %+v", st.V4)
		}
		if !strings.Contains(strings.Join(st.V4.Detail, " "), "缺少 fwmark") {
			t.Fatalf("细节应说明缺少 fwmark: %v", st.V4.Detail)
		}
	})

	t.Run("restore", func(t *testing.T) {
		m, f, _, index, orig := setup(t)
		f.ipRules[4][index] = fakeRule{Pref: orig.Pref, Mark: orig.Mark, Mask: 0x30000000, Table: orig.Table}
		if st, _ := m.Status(ctx()); st.Up() {
			t.Fatal("漂移时应为 partial")
		}
		f.ipRules[4][index] = orig
		st, _ := m.Status(ctx())
		if !st.Up() {
			t.Fatalf("恢复后应回到 up: %s %v", st.State, st.Detail)
		}
	})

	t.Run("duplicate-rpdb-rule", func(t *testing.T) {
		m, f, _, _, orig := setup(t)
		f.ipRules[4] = append(f.ipRules[4], fakeRule{Pref: orig.Pref, Mark: orig.Mark, Table: orig.Table})
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.RPDB || st.V4.Problem != ProblemDamaged {
			t.Fatalf("重复 RPDB 规则必须判为 damaged: %+v", st.V4)
		}
		if !strings.Contains(strings.Join(st.V4.Detail, " "), "重复") {
			t.Fatalf("细节应说明重复: %v", st.V4.Detail)
		}
	})

	t.Run("route-content", func(t *testing.T) {
		m, f, _, _, _ := setup(t)
		f.routes[4][7100] = append(f.routes[4][7100], "10.0.0.0/8 dev lo")
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.Route || st.V4.Problem != ProblemDamaged {
			t.Fatalf("自有路由表出现额外条目必须判为 damaged: %+v", st.V4)
		}
		if !strings.Contains(strings.Join(st.V4.Detail, " "), "路由表条目数量异常") {
			t.Fatalf("细节应说明路由表异常: %v", st.V4.Detail)
		}
		f.routes[4][7100] = []string{"10.0.0.0/8 dev rmnet0"}
		st, _ = m.Status(ctx())
		if st.Up() || st.V4.Route || st.V4.Problem != ProblemDamaged {
			t.Fatalf("自有路由表条目不是回送路由必须判为 damaged: %+v", st.V4)
		}
	})

	t.Run("scope", func(t *testing.T) {
		m, f, _, _, _ := setup(t)
		// Widen the takeover by hand: add a managed-UID exclusion rule.
		out := f.chains[4][ChainOut]
		extra := []string{"-m", "owner", "!", "--uid-owner", "10999", "-j", "RETURN"}
		f.chains[4][ChainOut] = append(append([][]string{}, out...), extra)
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.Scope {
			t.Fatalf("接管范围被改动必须使 Scope 为 false: %+v", st.V4)
		}
		if !strings.Contains(strings.Join(st.V4.Detail, " "), "接管范围与租约不符") {
			t.Fatalf("细节应说明接管范围: %v", st.V4.Detail)
		}
	})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
