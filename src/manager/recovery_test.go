package main

import (
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"

	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/events"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

// crashCore kills the core process and feeds the resulting exit event to the
// daemon, exactly like the event loop does.
func crashCore(t *testing.T, d *daemon) core.Exit {
	t.Helper()
	pid := d.sup.PID()
	if pid <= 0 {
		t.Fatal("前置条件失败：核心未运行")
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("无法终止核心: %v", err)
	}
	select {
	case ex := <-d.coreExitCh:
		d.onCoreExit(ex)
		return ex
	case <-time.After(5 * time.Second):
		t.Fatal("核心退出事件未到达")
	}
	return core.Exit{}
}

// fireCoreRetry fast-forwards the core restart deadline and serves the timer.
func fireCoreRetry(t *testing.T, d *daemon) {
	t.Helper()
	if d.st.Retry.Core.NextAt == 0 {
		t.Fatal("没有待执行的核心重试")
	}
	d.coreDue = time.Now().Add(-time.Second)
	d.st.Retry.Core.NextAt = d.coreDue.Unix()
	d.persist()
	d.onTimer()
}

// fireNetRetry fast-forwards the takeover retry deadline and serves the timer.
func fireNetRetry(t *testing.T, d *daemon) {
	t.Helper()
	if d.st.Retry.Network.NextAt == 0 {
		t.Fatal("没有待执行的接管重试")
	}
	d.netDue = time.Now().Add(-time.Second)
	d.st.Retry.Network.NextAt = d.netDue.Unix()
	d.persist()
	d.onTimer()
}

// assertDelay checks a persisted deadline against the contract backoff. The
// value is stored in whole seconds, so a +/-2s window is used.
func assertDelay(t *testing.T, what string, nextAt int64, want time.Duration) {
	t.Helper()
	if nextAt == 0 {
		t.Fatalf("%s: 未安排重试（next_at=0）", what)
	}
	got := time.Until(time.Unix(nextAt, 0))
	if got < want-2*time.Second || got > want+time.Second {
		t.Errorf("%s: 退避应为 %s，实际 %s", what, want, got)
	}
}

// A crash must withdraw the takeover and then restart inside the 1/3/10s budget;
// the fourth crash finds the budget spent and schedules nothing at all.
func TestCrashRestartRespectsBackoffAndBudget(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	if d.st.Retry.Core.Attempts != 0 {
		t.Fatalf("前置条件失败: %+v", d.st.Retry.Core)
	}

	// crash 1: withdrawal first, then a 1s deadline - never an immediate restart.
	crashCore(t, d)
	if dp.removeCount() == 0 {
		t.Error("核心异常退出必须先撤销接管")
	}
	if d.sup.Running() {
		t.Error("崩溃后必须按退避重试，不得立即重启核心")
	}
	if d.st.Retry.Core.Attempts != 1 {
		t.Errorf("第一次崩溃后应记 1 次重试: %d", d.st.Retry.Core.Attempts)
	}
	assertDelay(t, "第 1 次崩溃", d.st.Retry.Core.NextAt, 1*time.Second)

	// crashes 2 and 3: 3s, then 10s, each restart only when the timer fires.
	for i, want := range []time.Duration{3 * time.Second, 10 * time.Second} {
		fireCoreRetry(t, d)
		if !d.sup.Running() {
			t.Fatalf("第 %d 次重试应启动核心", i+2)
		}
		crashCore(t, d)
		if d.st.Retry.Core.Attempts != i+2 {
			t.Errorf("第 %d 次崩溃后重试计数应为 %d: %d", i+2, i+2, d.st.Retry.Core.Attempts)
		}
		assertDelay(t, fmt.Sprintf("第 %d 次崩溃", i+2), d.st.Retry.Core.NextAt, want)
	}

	// crash 4: the budget is spent - no restart, no deadline, reason recorded.
	fireCoreRetry(t, d)
	if !d.sup.Running() {
		t.Fatal("第 4 次重试应启动核心")
	}
	crashCore(t, d)
	if d.st.Retry.Core.Attempts != len(coreBackoff) {
		t.Errorf("预算耗尽后计数应为 %d: %d", len(coreBackoff), d.st.Retry.Core.Attempts)
	}
	if d.st.Retry.Core.NextAt != 0 {
		t.Errorf("预算耗尽后不得再安排重试: %d", d.st.Retry.Core.NextAt)
	}
	if d.sup.Running() {
		t.Error("预算耗尽后不得重启核心")
	}
	if d.st.Retry.Core.Reason == nil || *d.st.Retry.Core.Reason == "" {
		t.Error("预算耗尽必须记录原因")
	}
	if dl := d.nextDeadline(); !dl.IsZero() {
		t.Errorf("预算耗尽后定时器必须关闭: %v", dl)
	}
	// The user can always take over again: a start reopens the budget.
	if resp := d.cmdStart(); !resp.OK {
		t.Fatalf("用户 start 应重新开放预算: %+v", resp.Error)
	}
	if !d.sup.Running() || d.st.Retry.Core.Attempts != 0 {
		t.Errorf("start 后核心应运行且预算已重置: attempts=%d", d.st.Retry.Core.Attempts)
	}
}

// The takeover budget is independent: an exhausted network budget does not stop
// a core crash from re-applying the takeover, and ordinary events never reopen it.
func TestCrashAfterBudgetReappliesNetwork(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	dp.setStatus("partial", "all")
	dp.setApplyErr(&netrules.Error{Stage: "apply", Kind: netrules.KindUnknown, Cause: "预检读取失败", Retryable: true})
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}

	// Spend the whole 2/5/15s takeover budget.
	if err := d.applyNetwork(false); err == nil {
		t.Fatal("第一次接管应失败")
	}
	assertDelay(t, "第 1 次接管", d.st.Retry.Network.NextAt, 2*time.Second)
	fireNetRetry(t, d)
	assertDelay(t, "第 2 次接管", d.st.Retry.Network.NextAt, 5*time.Second)
	fireNetRetry(t, d)
	assertDelay(t, "第 3 次接管", d.st.Retry.Network.NextAt, 15*time.Second)
	fireNetRetry(t, d) // the fourth attempt reports the budget as spent
	if !d.netBudgetSpent() {
		t.Fatalf("接管预算应用尽: %+v", d.st.Retry.Network)
	}
	spent := dp.applyCount()
	if spent != len(netBackoff)+1 {
		t.Fatalf("接管尝试次数应为 %d: %d", len(netBackoff)+1, spent)
	}

	// An ordinary event must not re-apply rules with a spent budget.
	d.onNetlink(events.Event{Kinds: []string{"link"}})
	if dp.applyCount() != spent {
		t.Errorf("预算用尽后普通事件不得重应用: %d -> %d", spent, dp.applyCount())
	}

	// A core crash is a relevant change: after the restart the takeover is
	// re-applied even though the budget was exhausted.
	crashCore(t, d)
	if d.st.Retry.Core.Attempts != 1 {
		t.Fatalf("崩溃后应安排一次核心重启: %+v", d.st.Retry.Core)
	}
	fireCoreRetry(t, d)
	if !d.sup.Running() {
		t.Fatal("核心应在退避后重新启动")
	}
	if dp.applyCount() != spent+1 {
		t.Errorf("核心重启后必须重新应用接管（即使网络预算已用尽）: %d -> %d", spent, dp.applyCount())
	}
	if d.st.Retry.Network.Attempts != 1 {
		t.Errorf("重新开放的接管预算应重新计数: %d", d.st.Retry.Network.Attempts)
	}
}

// An exit received while waiting for the transparent listeners enters the
// unified recovery flow instead of being swallowed.
func TestExitDuringListenerWaitRestarts(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	// The listeners never appear and the core dies while we wait for them.
	dp.mu.Lock()
	dp.listeners = false
	dp.mu.Unlock()
	go func() {
		time.Sleep(30 * time.Millisecond)
		_ = syscall.Kill(d.sup.PID(), syscall.SIGKILL)
	}()
	ei := d.awaitReady()
	if ei == nil {
		t.Fatal("核心在等待监听期间退出必须报错")
	}
	if d.sup.Running() {
		t.Error("核心应已退出")
	}
	if dp.removeCount() == 0 {
		t.Error("等待期间的退出必须进入统一恢复流程（先撤流）")
	}
	if d.st.Retry.Core.Attempts != 1 || d.st.Retry.Core.NextAt == 0 {
		t.Errorf("等待期间的退出必须走退避重试: %+v", d.st.Retry.Core)
	}
	if d.st.Core.PID != 0 {
		t.Errorf("核心退出后必须清空 pid: %d", d.st.Core.PID)
	}
}

// Every generation reported by a (possibly coalesced) exit event is booked
// exactly once, and an exit of a replaced generation never restarts anything.
func TestExitLedgerAccountsCoalescedGenerations(t *testing.T) {
	p := testPaths(t)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, false, dp)
	d.st.Core.Generation = 7
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"

	// No core is owned: the event only updates the accounting.
	d.onCoreExit(core.Exit{Reason: core.ReasonCrash, Generation: 7, Merged: []string{"6:crash", "5:core_replace"}})
	for _, g := range []int64{7, 6, 5} {
		if !d.exited[g] {
			t.Errorf("代次 %d 未记账", g)
		}
	}
	if len(d.exited) != 3 {
		t.Errorf("应记账 3 个代次: %v", d.exited)
	}
	if d.st.Retry.Core.NextAt != 0 || d.st.Retry.Core.Attempts != 0 {
		t.Errorf("不属于当前代次的退出不得触发重启: %+v", d.st.Retry.Core)
	}
	// Re-delivery is idempotent.
	d.onCoreExit(core.Exit{Reason: core.ReasonCrash, Generation: 7, Merged: []string{"6:crash", "5:core_replace"}})
	if len(d.exited) != 3 {
		t.Errorf("重复投递不得重复记账: %v", d.exited)
	}

	// A coalesced event whose folded entry is the generation we own is live.
	d.liveGen = 4
	d.onCoreExit(core.Exit{Reason: core.ReasonUserStop, Generation: 7, Merged: []string{"4:crash"}})
	if d.st.Retry.Core.Attempts != 1 {
		t.Errorf("属于当前代次的折叠退出必须触发起始恢复: %+v", d.st.Retry.Core)
	}
	if d.liveGen != 0 {
		t.Error("处理完退出后不应再持有核心代次")
	}
}

// sb recover re-applies the takeover for the current desired intent and never
// changes the desired running state or the scope.
func TestRecoverReappliesTakeover(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	// The takeover budget is exhausted: recover is allowed to reopen it.
	d.st.Retry.Network = store.RetryBudget{Attempts: len(netBackoff)}
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	resp := d.recoverTakeover()
	if !resp.OK {
		t.Fatalf("recover 应成功: %+v", resp.Error)
	}
	if dp.applyCount() != 1 {
		t.Fatalf("recover 必须重新应用接管: %d", dp.applyCount())
	}
	if sc := dp.scopes(); sc[0].Kind != netrules.ScopeAll {
		t.Errorf("recover 必须应用当前期望范围: %+v", sc[0])
	}
	if !d.st.Desired.Running || d.st.Desired.Scope != "all" {
		t.Error("recover 不得改变期望运行状态与范围")
	}
	if !strings.Contains(resp.Output, "recover=ok") {
		t.Errorf("输出应说明恢复成功: %q", resp.Output)
	}
	if d.st.Retry.Network.Attempts != 0 {
		t.Errorf("接管成功后预算应清零: %+v", d.st.Retry.Network)
	}
	// The core was already running: recover must not restart it.
	if d.st.Core.Generation != 1 {
		t.Errorf("核心已在运行时 recover 不应重启核心: generation=%d", d.st.Core.Generation)
	}
}

// A residue is never reported as a successful recovery, and a stopped service
// cannot be "recovered" into a running one.
func TestRecoverFailsOnPartialResidue(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)

	t.Run("服务未启用", func(t *testing.T) {
		dp := newFakeDataPlane()
		d := newTestDaemonWith(t, p, false, dp)
		d.st.Desired.Running = false
		d.st.Desired.Scope = "all"
		resp := d.recoverTakeover()
		if resp.OK {
			t.Fatal("服务未启用时 recover 不得返回成功")
		}
		if resp.Error == nil || resp.Error.Stage != "service" || resp.Error.Kind != "stopped" {
			t.Fatalf("必须给出明确的 stage/kind: %+v", resp.Error)
		}
		if resp.Error.Cause == "" || resp.Error.Hint == "" {
			t.Errorf("必须给出 cause 与 hint: %+v", resp.Error)
		}
		if dp.applyCount() != 0 || dp.removeCount() != 0 {
			t.Errorf("服务未启用时不得改动数据面: apply=%d remove=%d", dp.applyCount(), dp.removeCount())
		}
		if d.st.Desired.Running || d.st.Desired.Scope != "all" {
			t.Error("recover 不得改变期望状态")
		}
	})

	t.Run("残留 PARTIAL", func(t *testing.T) {
		dp := newFakeDataPlane()
		// Apply reports success but the verified state is a residue.
		dp.setStatusDetail("partial", "all", netrules.ProblemDamaged, []string{"4PRE 缺失"})
		d := newTestDaemonWith(t, p, true, dp)
		d.st.Desired.Running = true
		d.st.Desired.Scope = "all"
		d.persist()
		if err := d.startCore(core.ReasonUserStop); err != nil {
			t.Fatalf("startCore: %v", err)
		}
		resp := d.recoverTakeover()
		if resp.OK {
			t.Fatal("存在 partial 残留时 recover 不得返回成功")
		}
		if resp.Error == nil || resp.Error.Stage != "network.verify" {
			t.Fatalf("必须报告核验阶段失败: %+v", resp.Error)
		}
		if resp.Error.Kind != netrules.ProblemDamaged {
			t.Errorf("kind 应来自网络核验: %+v", resp.Error)
		}
		if len(resp.Error.Detail) == 0 || !strings.Contains(strings.Join(resp.Error.Detail, ";"), "4PRE 缺失") {
			t.Errorf("必须带具体残留证据: %v", resp.Error.Detail)
		}
		if d.st.Network.State != "partial" {
			t.Errorf("状态应记录真实残留: %s", d.st.Network.State)
		}
		if !d.st.Desired.Running || d.st.Desired.Scope != "all" {
			t.Error("recover 失败也不得改变期望状态")
		}
	})

	t.Run("无租约孤儿", func(t *testing.T) {
		dp := newFakeDataPlane()
		dp.setApplyErr(&netrules.Error{Stage: "apply", Kind: netrules.KindOrphan,
			Cause: "存在无租约的自有链，拒绝改动", Retryable: false, Hint: "人工核对", Detail: []string{"iptables -4 存在 NSB_OUT"}})
		d := newTestDaemonWith(t, p, true, dp)
		d.st.Desired.Running = true
		d.st.Desired.Scope = "all"
		d.persist()
		if err := d.startCore(core.ReasonUserStop); err != nil {
			t.Fatalf("startCore: %v", err)
		}
		resp := d.recoverTakeover()
		if resp.OK {
			t.Fatal("孤儿残留时 recover 不得返回成功")
		}
		if resp.Error == nil || resp.Error.Kind != netrules.KindOrphan {
			t.Fatalf("必须透传 orphan: %+v", resp.Error)
		}
		if d.st.Network.State != "orphan" {
			t.Errorf("网络状态应为 orphan: %s", d.st.Network.State)
		}
	})
}
