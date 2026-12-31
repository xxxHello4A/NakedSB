// Abnormal-exit recovery: one state machine for every way a core process can
// end, and two independent bounded retry budgets (core restart 1/3/10s, network
// takeover 2/5/15s). "recover" (sb recover) is the user-triggered retry of the
// takeover for the current desired intent.
package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/events"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

// recordExit books every generation an exit event accounts for. A coalesced
// event covers several generations (Exit.Generations), so a burst is never lost;
// every generation is booked exactly once.
func (d *daemon) recordExit(ex core.Exit) []int64 {
	if d.exited == nil {
		d.exited = map[int64]bool{}
	}
	var fresh []int64
	for _, g := range ex.Generations() {
		if g == 0 || d.exited[g] {
			continue
		}
		d.exited[g] = true
		fresh = append(fresh, g)
	}
	// Keep the ledger bounded: generations far behind the current one can no
	// longer be reported by the supervisor.
	if len(d.exited) > 2*core.MaxPendingExits {
		cut := d.st.Core.Generation - int64(core.MaxPendingExits)
		for g := range d.exited {
			if g < cut {
				delete(d.exited, g)
			}
		}
	}
	return fresh
}

// exitForGeneration resolves an exit event against the generation the daemon
// owns. ok is false when the event belongs to an already replaced process; the
// reason of a folded generation is read back from Exit.Merged.
func exitForGeneration(ex core.Exit, gen int64) (core.Exit, bool) {
	if gen == 0 {
		return ex, false
	}
	if ex.Generation == gen {
		return ex, true
	}
	for _, m := range ex.Merged {
		if i := strings.IndexByte(m, ':'); i > 0 {
			if g, err := strconv.ParseInt(m[:i], 10, 64); err == nil && g == gen {
				return core.Exit{Reason: core.ExitReason(m[i+1:]), Generation: gen, PID: ex.PID, At: ex.At}, true
			}
		}
	}
	return ex, false
}

// onCoreExit is the single entry point for a core process that ended. It
// classifies why the process ended and runs the matching policy; an exit of an
// already replaced generation only updates the accounting.
func (d *daemon) onCoreExit(ex core.Exit) {
	fresh := d.recordExit(ex)
	live, isLive := exitForGeneration(ex, d.liveGen)
	if !isLive {
		d.log.Log("core", "info", "忽略已替换核心进程的退出 generation=%d reason=%s（本次记账 %d 个代次）", ex.Generation, ex.Reason, len(fresh))
		return
	}
	if live.Lifetime >= stableWindow {
		d.st.Retry.Core = store.RetryBudget{}
		d.coreDue = time.Time{}
	}
	d.clearCoreIdentity(live)
	if d.switching {
		return
	}

	// A crash inside the verification window means the new configuration did
	// not survive: restore the old configuration *and* the old service.
	if p := d.pending; p != nil && p.gen == live.Generation && live.Reason == core.ReasonCrash {
		d.pending = nil
		ei := d.rollbackAndRestore("新配置下核心启动后退出")
		respond(p.reply, &Response{OK: false, OpID: p.opID, Revision: d.st.Revision, Error: ei})
		d.persist()
		return
	}

	switch live.Reason {
	case core.ReasonUserStop, core.ReasonDaemonExit:
		// Intentional stop: no restart. A user stop already cancelled every
		// pending retry, so nothing is left to schedule.
		d.log.Log("core", "info", "核心已按计划停止 reason=%s", live.Reason)
	case core.ReasonModuleDisable, core.ReasonModuleRemove:
		// The module is going away: leave nothing behind.
		if err := d.removeNetwork(); err != nil {
			d.log.Log("net", "error", "模块收尾撤销接管失败: %s", d.errCause(err))
		}
	case core.ReasonConfigReplace, core.ReasonCoreReplace:
		// The binary or the configuration was replaced outside the normal flow:
		// restart at once, no crash budget is consumed.
		d.log.Log("core", "info", "核心因替换退出 reason=%s，立即重新启动", live.Reason)
		if d.st.Desired.Running {
			d.st.Retry.Core = store.RetryBudget{}
			d.restartCoreQuick(live.Reason)
		}
	default:
		d.crashRestart(live)
	}
	d.persist()
}

// crashRestart is the unified abnormal-exit state machine: withdraw the takeover
// first (rules must never point at a dead core), then restart within the
// 1/3/10s budget. When the budget is spent the core stays down and the reason is
// kept until the user acts (sb start / sb recover).
func (d *daemon) crashRestart(ex core.Exit) {
	if d.currentScope().Kind != netrules.ScopeOff || d.st.Network.State != "down" {
		if err := d.removeNetwork(); err != nil {
			d.log.Log("net", "error", "核心异常退出后撤销接管失败: %s", d.errCause(err))
		}
	}
	if !d.st.Desired.Running {
		d.log.Log("core", "info", "核心异常退出 code=%d，但服务未被要求运行，不重启", ex.Code)
		return
	}
	d.log.Log("core", "warn", "核心异常退出 pid=%d generation=%d code=%d，撤销接管并按预算重试", ex.PID, ex.Generation, ex.Code)
	d.scheduleCoreRestart("核心异常退出 code=" + strconv.Itoa(ex.Code))
}

// scheduleCoreRestart applies the 1/3/10s restart budget. Once the budget is
// spent no further restart is scheduled: the core stays down and status reports
// the recorded reason.
func (d *daemon) scheduleCoreRestart(reason string) {
	if d.st.Retry.Core.Attempts >= len(coreBackoff) {
		d.st.Retry.Core.Reason = &reason
		d.st.Retry.Core.NextAt = 0
		d.persist()
		d.log.Log("core", "error", "核心重启预算用尽（%d 次），停止重试: %s", len(coreBackoff), reason)
		return
	}
	delay := coreBackoff[d.st.Retry.Core.Attempts]
	d.st.Retry.Core.Attempts++
	d.st.Retry.Core.Reason = &reason
	d.coreDue = time.Now().Add(delay)
	d.st.Retry.Core.NextAt = d.coreDue.Unix()
	d.persist()
	d.log.Log("core", "warn", "核心重启 %d/%d，%s 后重试: %s", d.st.Retry.Core.Attempts, len(coreBackoff), delay, reason)
}

// scheduleCoreRetry classifies a start failure: a permanent error stops at once,
// anything else enters the same restart budget as a crash.
func (d *daemon) scheduleCoreRetry(err error) {
	if ce, ok := err.(*core.CheckError); ok && ce.Permanent {
		reason := ce.Stage + ": " + ce.Cause
		d.st.Retry.Core.Attempts = len(coreBackoff)
		d.st.Retry.Core.Reason = &reason
		d.st.Retry.Core.NextAt = 0
		d.persist()
		d.log.Log("core", "error", "永久错误，停止重试: %s", reason)
		return
	}
	d.scheduleCoreRestart(d.errCause(err))
}

func coreErrInfo(err error) *ErrorInfo {
	ce := core.AsCheckError(err)
	return &ErrorInfo{Stage: ce.Stage, Cause: ce.Cause, Retryable: ce.Retryable, Hint: ce.Hint}
}

// clearCoreIdentity forgets the running core process once it ended.
func (d *daemon) clearCoreIdentity(ex core.Exit) {
	if ex.Generation != 0 {
		d.log.Log("core", "info", "核心退出 pid=%d generation=%d reason=%s code=%d", ex.PID, ex.Generation, ex.Reason, ex.Code)
	}
	d.liveGen = 0
	d.corePID.Store(0)
	d.coreStart.Store(0)
	d.st.Core.PID = 0
	d.st.Core.StartTicks = 0
}

// retryCoreStart serves the core restart deadline.
func (d *daemon) retryCoreStart() {
	d.st.Retry.Core.NextAt = 0
	d.persist()
	// A user stop cancels every pending retry.
	if !d.st.Desired.Running {
		return
	}
	d.restartCoreQuick(core.ReasonDaemonExit)
}

// restartCoreQuick starts a fresh core generation, waits (bounded) for the
// transparent listeners and restores the takeover. A fresh core generation is a
// confirmed relevant change, so the takeover budget is reopened for it.
func (d *daemon) restartCoreQuick(reason core.ExitReason) {
	if err := d.startCore(reason); err != nil {
		d.scheduleCoreRetry(err)
		return
	}
	if ei := d.awaitReady(); ei != nil {
		return
	}
	if err := d.applyNetwork(true); err != nil {
		d.log.Log("net", "error", "核心重启后恢复接管失败: %s", d.errCause(err))
	}
}

// retryNetworkApply serves the takeover retry deadline. The budget is not
// reopened: the retry consumes it like any other attempt (applyNetwork writes
// the next deadline, or clears it when the budget is spent).
func (d *daemon) retryNetworkApply() {
	if !d.st.Desired.Running || !d.sup.Running() || d.currentScope().Kind == netrules.ScopeOff {
		// Nothing to retry: drop the deadline so the single timer can disarm.
		d.st.Retry.Network.NextAt = 0
		d.persist()
		return
	}
	if err := d.applyNetwork(false); err != nil {
		d.log.Log("net", "error", "接管重试失败: %s", d.errCause(err))
	}
}

// settle restores a retry budget once its component stayed healthy for the
// stable window. It is evaluated on events only (never on a periodic wake-up),
// so an idle service does no work at all.
func (d *daemon) settle() {
	if d.st.Retry.Core.Attempts > 0 && d.sup.Running() && d.liveGen != 0 && d.liveGen == d.st.Core.Generation {
		if !d.coreBegan.IsZero() && time.Since(d.coreBegan) >= stableWindow {
			d.st.Retry.Core = store.RetryBudget{}
			d.persist()
		}
	}
}

func retryAt(exact time.Time, recorded int64) time.Time {
	if exact.IsZero() {
		return time.Unix(recorded, 0)
	}
	return exact
}

// recoverTakeover is sb recover: it retries the takeover for the current desired
// intent, re-applying exactly the rules that scope asks for and verifying them.
// It never changes desired.running or the scope, and it never reports success
// while a residue (partial/orphan/unknown) is still present.
func (d *daemon) recoverTakeover() *Response {
	if !d.st.Desired.Running {
		return &Response{OK: false, Revision: d.st.Revision, Error: &ErrorInfo{
			Stage: "service", Kind: "stopped",
			Cause:     "服务未启用，recover 只重试接管、不改变期望运行状态",
			Retryable: false, Hint: "执行 sb start 启动服务；恢复系统网络请执行 sb stop",
		}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	// A user action reopens both budgets; earlier read results are stale now.
	d.st.Retry = store.Retry{}
	d.persist()
	d.invalidateOps("recover 重试接管")

	if !d.sup.Running() {
		if err := d.startCore(core.ReasonUserStop); err != nil {
			d.scheduleCoreRetry(err)
			return &Response{OK: false, Revision: d.st.Revision, Error: coreErrInfo(err)}
		}
	}
	if ei := d.awaitReady(); ei != nil {
		d.persist()
		return &Response{OK: false, Revision: d.st.Revision, Error: ei}
	}
	// A subscription that gave up gets exactly one user-triggered attempt.
	if (d.nl == nil && d.st.Monitors.Netlink == events.StateFailed) || (d.nl != nil && d.nl.Status().State == events.StateFailed) {
		if err := d.restartNetlink(); err != nil {
			return &Response{Error: &ErrorInfo{Stage: "monitor.netlink", Cause: "监听器重建失败，接管尚未经本次核验", Retryable: true, Hint: "检查网络权限后重试"}}
		}
	}

	scope := d.currentScope()
	if scope.Kind == netrules.ScopeOff {
		// Nothing to install: prove that nothing is left.
		st, err := d.nr.Status(ctx)
		if err != nil || st == nil {
			return &Response{OK: false, Revision: d.st.Revision, Error: &ErrorInfo{Stage: "status", Cause: "网络状态查询失败", Retryable: true, Hint: "执行 sb doctor"}}
		}
		d.st.Network.State = st.State
		if st.State == "down" || st.Up() {
			d.st.LastVerified = time.Now().Unix()
		}
		d.persist()
		if st.State != "down" {
			return &Response{OK: false, Revision: d.st.Revision, Output: "recover=failed\nnetwork=" + st.State + "\n",
				Error: &ErrorInfo{Stage: "network", Kind: st.Problem, Cause: "期望关闭接管但存在残留: " + st.State, Retryable: false, Hint: "执行 sb doctor 查看 network_detail 后人工核对", Detail: st.Detail}}
		}
		return &Response{OK: true, Revision: d.st.Revision, Output: "recover=ok\nnetwork=down\nscope=off\n"}
	}

	if err := d.applyNetwork(true); err != nil {
		return &Response{OK: false, Revision: d.st.Revision, Output: "recover=failed\n", Error: netErrInfo(err)}
	}
	// Verify independently of Apply's own verdict: a residue is never success.
	st, err := d.nr.Status(ctx)
	if err != nil || st == nil {
		return &Response{OK: false, Revision: d.st.Revision, Output: "recover=failed\n",
			Error: &ErrorInfo{Stage: "status", Cause: "接管后网络状态查询失败", Retryable: true, Hint: "执行 sb doctor"}}
	}
	d.st.Network.State = st.State
	if st.State == "down" || st.Up() {
		d.st.LastVerified = time.Now().Unix()
	}
	d.persist()
	if !st.Up() || !scopeMatches(st.Scope, d.st.Desired) {
		return &Response{OK: false, Revision: d.st.Revision, Output: "recover=failed\nnetwork=" + st.State + "\n",
			Error: &ErrorInfo{Stage: "network.verify", Kind: st.Problem, Cause: "接管未达成: " + st.State, Retryable: true, Hint: "执行 sb doctor 查看具体对象", Detail: st.Detail}}
	}
	return &Response{OK: true, Revision: d.st.Revision, Output: fmt.Sprintf("recover=ok\nnetwork=%s\nscope=%s\n", st.State, scope.String())}
}
