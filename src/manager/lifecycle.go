// Core process lifecycle: start, stop, restart, readiness wait, module
// (disable/remove/update) events and the leftover-process reconciliation done
// at startup. The core is always supervised through exec.Command + cmd.Wait
// inside internal/core.Supervisor; nothing here polls a pid.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/events"
	"nakedsb.local/manager/internal/freezer"
	"nakedsb.local/manager/internal/store"
)

// resumeService honours the persisted intent after a (re)start: it either brings
// the core up and restores the takeover - reopening the takeover budget once,
// because a freshly started manager observes the network afresh - or makes sure
// nothing is left behind.
func (d *daemon) resumeService() {
	if d.st.Desired.Running {
		if err := d.startCore(core.ReasonDaemonExit); err != nil {
			d.scheduleCoreRetry(err)
			return
		}
		if ei := d.awaitReady(); ei != nil {
			return
		}
		if err := d.applyNetwork(true); err != nil {
			d.log.Log("net", "error", "启动时恢复接管失败: %s", d.errCause(err))
		}
		return
	}
	// Never leave rules behind that point at a dead core.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if st, err := d.nr.Status(ctx); err == nil && st != nil && st.State != "down" {
		_ = d.removeNetwork()
	}
}

// startCore launches the next core generation. The derived run configuration is
// rebuilt first, so a cleaned run/ directory never blocks a start and a stale
// effective.json is never used.
func (d *daemon) startCore(reason core.ExitReason) error {
	if d.sup.Running() {
		return nil
	}
	if err := d.ensureEffective(); err != nil {
		d.log.Log("core", "error", "运行配置不可用: %s", d.errCause(err))
		return err
	}
	// Verify the binary can execute here before spawning it; a missing or broken
	// core is permanent and is never retried on a timer.
	info, err := d.doCheckCore(d.p.Core, core.Options{DataRoot: d.p.DataRoot, Config: effectiveConfigPath(d.p)})
	if err != nil {
		d.log.Log("core", "error", "核心检查失败: %s", d.errCause(err))
		return err
	}
	_ = reason
	d.st.Core.Generation++
	gen := d.st.Core.Generation
	pid, err := d.sup.Start(gen)
	if err != nil {
		return &core.CheckError{Stage: "core.start", Cause: "核心启动失败: " + err.Error(), Retryable: true, Hint: "检查核心架构与权限"}
	}
	ticks := core.StartTicks(d.p.ProcDir, pid)
	d.liveGen = gen
	d.corePID.Store(int64(pid))
	d.coreStart.Store(ticks)
	d.st.Core.PID = pid
	d.st.Core.StartTicks = ticks
	d.st.Core.Version = info.Version
	d.coreBegan = time.Now()
	d.st.Core.StartedAt = d.coreBegan.Unix()
	d.st.Core.BootID = bootID(d.p)
	if err := d.persist(); err != nil {
		d.shutdownCore(core.ReasonDaemonExit)
		return &core.CheckError{Stage: "state.write", Cause: "无法记录新进程身份", Permanent: true}
	}
	if d.p.TestRoot == "" {
		if ok, detail := freezer.Inspect(d.p.ProcDir, pid); !ok {
			d.shutdownCore(core.ReasonDaemonExit)
			return &core.CheckError{Stage: "core.cgroup", Cause: detail, Permanent: true, Hint: "检查 KSU 权限与 /proc 访问，未启用接管"}
		}
	}
	d.log.Log("core", "info", "核心已启动 pid=%d generation=%d version=%s", pid, gen, info.Version)
	return nil
}

// shutdownCore stops the core on purpose and drains the exit event of the
// generation it owned. Other exit events that arrive meanwhile are only booked,
// never fed into the recovery state machine: this stop is intentional.
func (d *daemon) shutdownCore(reason core.ExitReason) {
	if !d.sup.Running() {
		if d.liveGen != 0 {
			d.clearCoreIdentity(core.Exit{Generation: d.liveGen, Reason: reason})
		}
		return
	}
	if err := d.sup.Stop(reason, 8*time.Second); err != nil {
		d.log.Log("core", "warn", "停止核心失败: %v", err)
	}
	deadline := time.Now().Add(9 * time.Second)
	for d.sup.Running() && time.Now().Before(deadline) {
		select {
		case ex := <-d.coreExitCh:
			d.recordExit(ex)
			if _, ok := exitForGeneration(ex, d.liveGen); ok {
				d.clearCoreIdentity(ex)
			}
		case <-time.After(100 * time.Millisecond):
		}
	}
	if d.liveGen != 0 && !d.sup.Running() {
		d.clearCoreIdentity(core.Exit{Generation: d.liveGen, Reason: reason})
	}
}

// waitListeners waits (bounded, only during start/restart/recover) for the
// transparent listeners. A core exit during the wait is returned, never
// swallowed: the caller hands it to the unified recovery state machine.
func (d *daemon) waitListeners(timeout time.Duration) (ready bool, ex *core.Exit) {
	deadline := time.Now().Add(timeout)
	interval := 120 * time.Millisecond
	for {
		if d.stopPending.Load() > 0 || d.moduleFlagExists("disable") || d.moduleFlagExists("remove") || len(d.sigCh) > 0 {
			return false, nil
		}
		if d.sup.Running() && d.readyOwned() {
			return true, nil
		}
		if !d.sup.Running() || time.Now().After(deadline) {
			return false, nil
		}
		select {
		case e := <-d.coreExitCh:
			if _, ok := exitForGeneration(e, d.liveGen); !ok {
				d.recordExit(e)
				continue
			}
			return false, &e
		case <-time.After(min(interval, time.Until(deadline))):
			interval = min(2*interval, time.Second)
		}
	}
}

// awaitReady waits for the listeners and turns a failure into the CLI error
// shape. An exit during the wait enters the unified recovery flow.
func (d *daemon) awaitReady() *ErrorInfo {
	ready, ex := d.waitListeners(listenerWait)
	if ex != nil {
		d.onCoreExit(*ex)
		return &ErrorInfo{Stage: "core.ready", Cause: "核心启动后立即退出（已进入恢复流程）", Retryable: true, Hint: "执行 sb logs --category core 查看原因，随后执行 sb status"}
	}
	if !ready {
		if d.stopPending.Load() > 0 || d.moduleFlagExists("disable") || d.moduleFlagExists("remove") || len(d.sigCh) > 0 {
			return &ErrorInfo{Stage: "core.cancelled", Cause: "收到停止请求，启动已中断"}
		}
		// 超时时把各协议族的监听核验详情写进日志：魔改内核若 /proc/net 状态字节或
		// socket 归属与预期不符，可以直接从日志看出卡在哪一项，而不是只有笼统一句。
		if sp, ok := d.nr.(listenerSummaryPlane); ok {
			d.log.Log("core", "warn", "监听超时或归属不符: %s", sp.ListenerSummary(true, useIPv6(d.p)))
		} else {
			d.log.Log("core", "warn", "监听超时或归属不符")
		}
		if !d.switching && d.liveGen != 0 {
			// Never leave an unready generation alive without an owner or a recovery plan.
			if d.st.Network.State != "down" {
				if err := d.removeNetwork(); err != nil {
					return netErrInfo(err)
				}
			}
			d.shutdownCore(core.ReasonDaemonExit)
			if d.st.Desired.Running {
				d.scheduleCoreRestart("监听超时或归属不符")
			}
		}
		return &ErrorInfo{Stage: "core.ready", Cause: "核心未在限时内监听透明端口", Retryable: true, Hint: "执行 sb logs --category core 查看原因"}
	}
	return nil
}

// startService brings the core up, waits for its listeners and restores the
// takeover. It never changes desired.running.
func (d *daemon) startService(reason core.ExitReason, forceNet bool) *ErrorInfo {
	if !d.sup.Running() {
		if err := d.startCore(reason); err != nil {
			d.scheduleCoreRetry(err)
			return coreErrInfo(err)
		}
	}
	if ei := d.awaitReady(); ei != nil {
		d.persist()
		return ei
	}
	if err := d.applyNetwork(forceNet); err != nil {
		return netErrInfo(err)
	}
	d.st.LastVerified = time.Now().Unix()
	d.persist()
	return nil
}

// cmdStart turns the service on: a user action, so both budgets are reopened.
func (d *daemon) cmdStart() *Response {
	if d.blocked != nil {
		return &Response{Error: &ErrorInfo{Stage: "core.orphan", Cause: d.blocked.Error(), Hint: "先核验遗留进程再停止服务"}}
	}
	d.exitAt = time.Time{}
	d.st.Desired.Running = true
	d.st.Retry = store.Retry{}
	if d.st.Desired.AutoUpdate {
		d.armUpdate()
	}
	if err := d.persist(); err != nil {
		return stateFailure(err)
	}
	out := "start=failed\n"
	if ei := d.startService(core.ReasonUserStop, true); ei != nil {
		if isNetworkStage(ei.Stage) {
			out += "network=failed\n"
		}
		return &Response{OK: false, Revision: d.st.Revision, Output: out, Error: ei}
	}
	return &Response{OK: true, Revision: d.st.Revision, Output: strings.Replace(out, "failed", "ok", 1) + fmt.Sprintf("core.pid=%d\nnetwork=%s\nscope=%s\n", d.sup.PID(), d.st.Network.State, d.st.Desired.Scope)}
}

func isNetworkStage(stage string) bool {
	return strings.HasPrefix(stage, "network")
}

// stopService withdraws the takeover and stops the core. The core is only
// stopped after the network removal is verified: on failure the core keeps
// running, the lease is kept for recovery and the intent is restored so status
// never lies. A user stop cancels every pending retry and in-flight operation.
// exitDaemon is true only for `sb stop`.
func (d *daemon) stopService(exitDaemon bool) *Response {
	if d.blocked != nil {
		if err := d.reconcileOrphanCore(); err != nil {
			return &Response{Error: &ErrorInfo{Stage: "core.orphan", Cause: err.Error()}}
		}
		d.blocked = nil
	}
	wasRunning := d.st.Desired.Running
	d.st.Desired.Running = false
	// A user stop cancels unexecuted retries and any pending verification.
	d.st.Retry = store.Retry{}
	d.persist()
	d.cancelPending("用户停止，取消配置验证")
	d.invalidateOps("用户停止")
	if err := d.removeNetwork(); err != nil {
		// Do not touch the core: it is still serving and the rules may still
		// point at it. Restore the intent and report the failure.
		d.st.Desired.Running = wasRunning
		d.persist()
		d.log.Log("net", "error", "停止中止：撤销接管失败，核心保持运行: %s", d.errCause(err))
		return &Response{OK: false, Revision: d.st.Revision, Output: "stop=failed\ncore=running:true\n", Error: netErrInfo(err)}
	}
	if d.st.Network.State != "down" {
		d.st.Desired.Running = wasRunning
		d.persist()
		return &Response{OK: false, Revision: d.st.Revision, Error: &ErrorInfo{Stage: "network", Cause: "撤销接管后状态不是 down", Retryable: true, Hint: "执行 sb doctor"}}
	}
	d.shutdownCore(core.ReasonUserStop)
	if d.sup.Running() {
		return &Response{Error: &ErrorInfo{Stage: "core.stop", Cause: "核心停止未完成"}}
	}
	if exitDaemon {
		// Deterministic exit: the daemon stops after this reply is written,
		// regardless of the auto-update setting.
		d.exitAt = time.Now().Add(400 * time.Millisecond)
	}
	if err := d.persist(); err != nil {
		d.exitAt = time.Time{}
		return stateFailure(err)
	}
	out := "stop=ok\n" + fmt.Sprintf("core=running:%t\nnetwork=%s\n", d.sup.Running(), d.st.Network.State)
	if exitDaemon {
		out += "daemon=exiting\n"
	}
	return &Response{OK: true, Revision: d.st.Revision, Output: out}
}

func (d *daemon) cmdStop() *Response { return d.stopService(true) }

// restartService restarts the core and the takeover inside the same daemon,
// without arming the exit timer.
func (d *daemon) restartService() *Response {
	if d.blocked != nil {
		return &Response{Error: &ErrorInfo{Stage: "core.orphan", Cause: d.blocked.Error(), Hint: "先核验遗留进程再停止服务"}}
	}
	d.exitAt = time.Time{}
	if d.st.Desired.Running || d.sup.Running() {
		if err := d.removeNetwork(); err != nil {
			d.log.Log("net", "error", "重启中止：撤销接管失败: %s", d.errCause(err))
			return &Response{OK: false, Revision: d.st.Revision, Output: "restart=failed\n", Error: netErrInfo(err)}
		}
	}
	d.st.Desired.Running = true
	d.st.Retry = store.Retry{}
	if d.st.Desired.AutoUpdate {
		d.armUpdate()
	}
	d.persist()
	d.cancelPending("重启服务，取消配置验证")
	d.invalidateOps("重启服务")
	if d.sup.Running() {
		d.shutdownCore(core.ReasonUserStop)
	}
	out := "restart=failed\n"
	if ei := d.startService(core.ReasonUserStop, true); ei != nil {
		if isNetworkStage(ei.Stage) {
			out += "network=failed\n"
		}
		return &Response{OK: false, Revision: d.st.Revision, Output: out, Error: ei}
	}
	return &Response{OK: true, Revision: d.st.Revision, Output: strings.Replace(out, "failed", "ok", 1) + fmt.Sprintf("core.pid=%d\nnetwork=%s\nscope=%s\n", d.sup.PID(), d.st.Network.State, d.st.Desired.Scope)}
}

// reloadConfig applies a changed configuration or core to a running service and
// returns what actually happened. The derived run configuration is validated by
// the real core before anything is torn down, the takeover is withdrawn and
// proven gone before the old process is stopped, and a failure is propagated to
// the caller (never swallowed) so it can restore and report the real state.
func (d *daemon) reloadConfig(reason core.ExitReason) *ErrorInfo {
	cand, ei := d.validateDerived()
	if ei != nil {
		d.log.Log("service", "error", "派生运行配置校验失败，取消重载: %s: %s", ei.Stage, ei.Cause)
		return ei
	}
	if cand != nil {
		cand.cleanup()
	}
	if err := d.rebuildEffective(); err != nil {
		d.log.Log("service", "error", "生成运行配置失败: %v", err)
		return &ErrorInfo{Stage: "config.effective", Cause: "生成运行配置失败: " + err.Error(), Retryable: true, Hint: "执行 sb rollback config 或 sb update"}
	}
	if !d.st.Desired.Running || !d.sup.Running() {
		if perr := persistState(d); perr != nil {
			return &ErrorInfo{Stage: "state.write", Cause: "保存状态失败: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限"}
		}
		return nil
	}
	if ei := d.replaceCore(reason); ei != nil {
		d.log.Log("service", "error", "重载配置失败: %s: %s", ei.Stage, ei.Cause)
		return ei
	}
	d.st.LastVerified = time.Now().Unix()
	if perr := persistState(d); perr != nil {
		return &ErrorInfo{Stage: "state.write", Cause: "保存状态失败: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限"}
	}
	return nil
}

// ------------------------------------------------------------------ module events

// moduleFlagExists reports whether a module flag file is present right now.
func (d *daemon) moduleFlagExists(name string) bool {
	_, err := os.Stat(filepath.Join(d.p.ModuleDir, name))
	return err == nil
}

// onFsEvent handles module directory changes. Every notification is resolved
// against the real flag files (events.ResolveFsEvent), so a stale or duplicated
// notification can never stop the service by mistake: deleting `disable`
// re-enables the module and never stops it.
func (d *daemon) onFsEvent(ev events.FsEvent) bool {
	if ev.Overflow {
		d.log.Log("service", "warn", "inotify 溢出，重新读取模块标志")
		return d.reconcileModuleFlags()
	}
	resolved, ok := events.ResolveFsEvent(ev, d.moduleFlagExists)
	if !ok {
		return false
	}
	switch resolved.Kind {
	case events.FsDisable:
		d.log.Log("service", "warn", "模块被禁用（disable 文件存在）")
		return d.moduleGoingAway(core.ReasonModuleDisable)
	case events.FsEnable:
		d.log.Log("service", "info", "模块重新启用（disable 文件已删除），不停服")
		d.moduleEnabled()
		return false
	case events.FsRemove:
		d.log.Log("service", "info", "模块被卸载（remove 文件存在）")
		return d.moduleGoingAway(core.ReasonModuleRemove)
	case events.FsRemoveCancel:
		d.log.Log("service", "info", "模块卸载已取消（remove 文件已删除），不停服")
		return false
	case events.FsUpdate:
		return d.moduleUpdated()
	}
	return false
}

// reconcileModuleFlags re-reads every module flag file (after an inotify
// overflow or a dead watch) and acts on the real state only.
func (d *daemon) reconcileModuleFlags() bool {
	if d.moduleFlagExists("remove") {
		return d.moduleGoingAway(core.ReasonModuleRemove)
	}
	if d.moduleFlagExists("disable") {
		return d.moduleGoingAway(core.ReasonModuleDisable)
	}
	d.moduleEnabled()
	return false
}

// An update flag is not permission to run an unchecked replacement.
func (d *daemon) moduleUpdated() bool {
	if d.moduleFlagExists("update") && d.st.Desired.Running && d.sup.Running() && d.pending == nil {
		if ei := d.reloadConfig(core.ReasonCoreReplace); ei != nil {
			d.log.Log("service", "error", "模块变更核验失败: %s", ei.Cause)
		}
	}
	return false
}

// Disable pauses execution, not user intent. The next authorized boot can resume it.
func (d *daemon) moduleGoingAway(reason core.ExitReason) bool {
	d.invalidateOps("服务即将退出")
	d.cancelPending("停止核验")
	d.st.Retry = store.Retry{}
	d.nextUpdateAt = time.Time{}
	if reason == core.ReasonModuleDisable {
		d.preDisableRunning = d.st.Desired.Running
		d.moduleDisabled = true
	}
	if err := d.withdrawTakeover(); err != nil {
		d.log.Log("net", "error", "无法安全撤销，保留核心和租约: %s", d.errCause(err))
		d.persist()
		return false
	}
	d.shutdownCore(reason)
	if d.sup.Running() {
		return false
	}
	d.st.Monitors.Supervisor = false
	if err := d.persist(); err != nil {
		d.exitCode = 1
	}
	return true
}

// moduleEnabled is reachable only when a disable did NOT take the daemon down
// (moduleGoingAway returned false because the takeover could not be safely
// withdrawn). On the normal path the daemon exits, inotify is closed, and the
// next authorized boot resumes via bootIntent instead.
func (d *daemon) moduleEnabled() {
	if !d.moduleDisabled || d.moduleFlagExists("disable") || d.moduleFlagExists("remove") {
		return
	}
	d.moduleDisabled = false
	if d.preDisableRunning && d.st.Desired.Running {
		if ei := d.startService(core.ReasonUserStop, true); ei != nil {
			d.log.Log("service", "error", "恢复失败: %s", ei.Cause)
		}
	}
}

// ------------------------------------------------------------ leftover process

// coreProcessIdentity decides whether a pid is *provably* this manager's core:
// the process must exist, its executable must be the managed core path (never a
// process that merely looks similar) and, when recorded, its start time must
// match so a recycled pid cannot pass.
func coreProcessIdentity(p config.Paths, pid int, ticks uint64) (bool, string) {
	if pid <= 0 {
		return false, "没有记录 pid"
	}
	dir := filepath.Join(p.ProcDir, strconv.Itoa(pid))
	if _, err := os.Stat(dir); err != nil {
		return false, "进程不存在"
	}
	exe, err := os.Readlink(filepath.Join(dir, "exe"))
	if err != nil {
		return false, "无法读取可执行路径"
	}
	if exe != p.Core {
		return false, "可执行路径不是受管核心: " + exe
	}
	if ticks != 0 {
		if cur := core.StartTicks(p.ProcDir, pid); cur != ticks {
			return false, "启动时间不匹配（pid 已被复用）"
		}
	}
	return true, ""
}

// reconcileOrphanCore deals with a core process left over from an unclean daemon
// exit. Only a proven member of this manager is terminated - never a process
// matched by name - so an unrelated program can never be killed, and two cores
// can never compete for the transparent port.
func (d *daemon) reconcileOrphanCore() error {
	pid := d.st.Core.PID
	if pid <= 0 {
		return nil
	}
	ok, why := coreProcessIdentity(d.p, pid, d.st.Core.StartTicks)
	if !ok {
		d.log.Log("core", "warn", "忽略遗留核心记录 pid=%d: %s（不按名字杀进程）", pid, why)
		d.st.Core.PID = 0
		d.st.Core.StartTicks = 0
		d.persist()
		return nil
	}
	if d.liveGen != 0 {
		return nil
	}
	if d.st.Core.StartTicks == 0 || (d.st.Core.BootID != "" && d.st.Core.BootID != bootID(d.p)) {
		return fmt.Errorf("遗留核心身份无法确认")
	}
	if err := d.withdrawTakeover(); err != nil {
		return err
	}
	kill := d.killProc
	if kill == nil {
		kill = syscall.Kill
	}
	d.log.Log("core", "warn", "发现本管理器遗留的核心进程 pid=%d，终止后重新接管", pid)
	if err := terminateRecorded(d.p, d.st.Core, kill); err != nil {
		return err
	}
	d.st.Core.PID = 0
	d.st.Core.StartTicks = 0
	d.persist()
	return nil
}
