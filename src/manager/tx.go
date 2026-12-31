// Ordered configuration transactions: the derived run configuration is built in
// a temporary directory and validated by the real core check before anything
// live changes; the takeover is withdrawn and proven gone before the old core
// process is stopped; every outcome is reported together with what is actually
// true afterwards (configuration, process and takeover kept apart).
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

// persistState is the commit-point state write. The shared writer only logs its
// own failure; a configuration transaction has to know about it, so every
// critical write goes through this seam. Tests replace it to simulate a failing
// disk, and it is the single line to point at daemon.persist() once that
// returns an error: `return d.persist()`.
var persistState = func(d *daemon) error {
	return d.persist()
}

// enterSwitch marks the window in which a core generation is being replaced (or
// the old one brought back). The returned function ends it. While it is open an
// exit reported through awaitReady/onCoreExit is only booked, never turned into
// a scheduled restart: this transaction owns the recovery. It is a no-op here
// and the single line to point at the daemon's switching flag:
//
//	var enterSwitch = func(d *daemon) func() { prev := d.switching; d.switching = true; return func() { d.switching = prev } }
var enterSwitch = func(d *daemon) func() {
	prev := d.switching
	d.switching = true
	return func() { d.switching = prev }
}

// readyOwnedHook reports whether the current core generation really owns its
// listening sockets. It defaults to the data-plane listener check and is the one
// line to switch to d.readyOwned() once that method exists.
var readyOwnedHook = func(d *daemon) bool {
	return d.readyOwned()
}

// derivedCandidate is a run configuration derived from candidate content inside
// a temporary directory. The live run/effective.json is not touched until this
// exact file has been accepted by the core.
type derivedCandidate struct {
	dir     string
	path    string
	data    []byte
	panelOn bool
}

func (c *derivedCandidate) cleanup() {
	if c != nil && c.dir != "" {
		_ = os.RemoveAll(c.dir)
	}
}

// prepareDerived builds the runtime configuration for body under the given
// panel setting without writing into the live data directory.
func prepareDerived(p config.Paths, body []byte, panelOn, hybrid bool) (*derivedCandidate, error) {
	doc, err := config.Parse(body)
	if err != nil {
		return nil, &core.CheckError{Stage: "config.validate", Cause: err.Error(), Retryable: false, Permanent: true,
			Hint: "链接内容不符合 NakedSB 配置结构"}
	}
	secret, err := config.PanelSecret(p)
	if err != nil {
		return nil, &core.CheckError{Stage: "config.effective", Cause: "面板密钥不可用: " + err.Error(), Retryable: true,
			Hint: "检查 config/panel.key 权限"}
	}
	data, err := config.RuntimeBytes(p, doc, secret, panelOn, useIPv6(p), hybrid)
	if err != nil {
		return nil, &core.CheckError{Stage: "config.effective", Cause: "无法派生运行配置: " + err.Error(), Retryable: false,
			Hint: "检查配置字段"}
	}
	dir, err := os.MkdirTemp(p.RunDir, "candidate-")
	if err != nil {
		return nil, &core.CheckError{Stage: "config.effective", Cause: "无法创建临时校验目录: " + err.Error(), Retryable: true,
			Hint: "检查 run 目录权限"}
	}
	path := filepath.Join(dir, "effective.json")
	if err := store.WriteFileAtomic(path, data, 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return nil, &core.CheckError{Stage: "config.effective", Cause: "无法写入临时运行配置: " + err.Error(), Retryable: true,
			Hint: "检查 run 目录权限"}
	}
	return &derivedCandidate{dir: dir, path: path, data: data, panelOn: panelOn}, nil
}

// checkDerived runs the real core check against a derived candidate file.
func (d *daemon) checkDerived(path string) (*core.Info, error) {
	return d.doCheckCore(d.p.Core, core.Options{DataRoot: d.p.DataRoot, Config: path})
}

// validateDerived derives and validates the run configuration for the
// configuration currently on disk, before any live file or process is touched.
// A missing config.json is not an error here: there is simply nothing to check.
func (d *daemon) validateDerived() (*derivedCandidate, *ErrorInfo) {
	body, err := os.ReadFile(d.p.Config)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, &ErrorInfo{Stage: "config.read", Cause: "读取 config.json 失败: " + err.Error(), Retryable: true, Hint: "检查 config 目录权限"}
	}
	cand, cerr := prepareDerived(d.p, body, d.st.Desired.Panel, d.st.Desired.Mode == "hybrid")
	if cerr != nil {
		ce := core.AsCheckError(cerr)
		return nil, &ErrorInfo{Stage: ce.Stage, Cause: ce.Cause, Retryable: ce.Retryable, Hint: ce.Hint}
	}
	if _, xerr := d.checkDerived(cand.path); xerr != nil {
		cand.cleanup()
		ce := core.AsCheckError(xerr)
		d.log.Log("service", "warn", "派生运行配置被拒绝: %s", core.CheckFailureLog(ce.ExitCode, ce.Line))
		return nil, &ErrorInfo{Stage: ce.Stage, Cause: ce.Cause, Retryable: ce.Retryable, Hint: ce.Hint}
	}
	return cand, nil
}

// withdrawTakeover removes the takeover and proves it is gone: the core is only
// ever stopped after this succeeded (a scope of "off" has to end up at "down"
// just the same, so an unexpected residue is never stepped over).
func (d *daemon) withdrawTakeover() error {
	if err := d.removeNetwork(); err != nil {
		return err
	}
	if d.st.Network.State != "down" {
		return &netrules.Error{Stage: "network", Kind: netrules.KindUnknown,
			Cause: "撤销接管后状态不是 down: " + d.st.Network.State, Retryable: true, Hint: "执行 sb doctor"}
	}
	return nil
}

// replaceCore puts a fresh core generation into service for the configuration
// now on disk: withdraw the takeover, stop the old process, start the new one,
// wait for its listeners and reinstall the takeover. The first failure is
// returned unchanged so the caller can recover and report it honestly.
func (d *daemon) replaceCore(reason core.ExitReason) *ErrorInfo {
	defer enterSwitch(d)()
	if err := d.withdrawTakeover(); err != nil {
		return netErrInfo(err)
	}
	if d.sup.Running() {
		d.shutdownCore(reason)
	}
	if err := d.startCore(reason); err != nil {
		d.scheduleCoreRetry(err)
		return coreErrInfo(err)
	}
	if ei := d.awaitReady(); ei != nil {
		return &ErrorInfo{Stage: "core.ready", Cause: ei.Cause, Retryable: true, Hint: ei.Hint, Detail: ei.Detail}
	}
	if err := d.applyNetwork(true); err != nil {
		return netErrInfo(err)
	}
	return nil
}

// verifyTakeover compares the measured takeover with the desired scope. "off"
// must really be down; anything else must be up and cover the desired scope.
// The measured state is written back, so status never claims more than measured.
func (d *daemon) verifyTakeover() *ErrorInfo {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	scopeOff := d.currentScope().Kind == netrules.ScopeOff
	ns, err := d.nr.Status(ctx)
	if err != nil || ns == nil {
		state := "unknown"
		detail := "无法读取网络状态"
		if err != nil {
			detail = "无法读取网络状态: " + d.errCause(err)
		}
		d.st.Network.State = state
		d.persist()
		return &ErrorInfo{Stage: "network.verify", Kind: netrules.KindUnknown, Cause: detail, Retryable: true,
			Hint: "执行 sb status 或 sb recover 核验接管"}
	}
	if scopeOff {
		if ns.State != "down" || ns.Up() {
			d.st.Network.State = ns.State
			d.persist()
			return &ErrorInfo{Stage: "network.verify", Cause: "已关闭接管但仍有残留规则: " + ns.State, Retryable: true,
				Hint: "执行 sb doctor 检查残留并执行 sb recover", Detail: append([]string(nil), ns.Detail...)}
		}
		d.st.Network.State = "down"
		d.st.Network.Detail = nil
		return nil
	}
	if !ns.Up() || !scopeMatches(ns.Scope, d.st.Desired) {
		d.st.Network.State = ns.State
		d.persist()
		return &ErrorInfo{Stage: "network.verify", Cause: "接管状态或范围与期望不符: " + ns.State + "/" + ns.Scope, Retryable: true,
			Hint: "执行 sb status 或 sb recover 核验接管", Detail: append([]string(nil), ns.Detail...)}
	}
	d.st.Network.State = ns.State
	return nil
}

// stateLines reports what is actually true right now, so a caller (and the
// WebUI behind it) never has to guess from an error alone.
func (d *daemon) stateLines(cfg string) string {
	net := d.st.Network.State
	if net == "" {
		net = "unknown"
	}
	return fmt.Sprintf("config=%s\ncore=running:%t\nnetwork=%s\nscope=%s\n", cfg, d.sup.Running(), net, d.st.Desired.Scope)
}

// configStateFor derives the configuration outcome from the failure class.
func configStateFor(ei *ErrorInfo) string {
	if ei != nil && ei.Stage == "config.rollback" {
		return "rollback_failed"
	}
	return "rolled_back"
}

// restoreRunningService brings the service back with the configuration now on
// disk (fresh generation, readiness, takeover, real verification). what names
// what was already restored, e.g. "配置已回滚". The five outcomes stay apart:
//
//	core.restart     configuration restored, core failed / not ready
//	network          core restored, takeover failed
//	network.verify   everything restarted, measured state not trustworthy
//	config.verify    fully restored (reported as an ordinary failure)
func (d *daemon) restoreRunningService(what, cause string, restart bool) *ErrorInfo {
	defer enterSwitch(d)()
	// The takeover is withdrawn and proven gone first: a failure here must never
	// stop the core that is still serving.
	if err := d.withdrawTakeover(); err != nil {
		ne := netErrInfo(err)
		return &ErrorInfo{
			Stage: "network", Kind: ne.Kind,
			Cause:     cause + "；" + what + "，但撤销接管失败，核心保持运行: " + d.errCause(err),
			Retryable: true, Hint: "执行 sb recover 重试撤销与接管",
			Detail: append([]string{cause}, ne.Detail...),
		}
	}
	if restart {
		if d.sup.Running() {
			d.shutdownCore(core.ReasonConfigReplace)
		}
		if err := d.startCore(core.ReasonConfigReplace); err != nil {
			d.scheduleCoreRetry(err)
			return &ErrorInfo{
				Stage: "core.restart", Cause: cause + "；" + what + "但核心恢复失败: " + d.errCause(err),
				Retryable: true, Hint: "执行 sb status 查看重试状态；处理原因后执行 sb recover",
				Detail: []string{cause},
			}
		}
		if ei := d.awaitReady(); ei != nil {
			return &ErrorInfo{
				Stage: "core.restart", Cause: cause + "；" + what + "但核心未就绪: " + ei.Cause,
				Retryable: true, Hint: "执行 sb logs --category core 查看原因",
				Detail: []string{cause},
			}
		}
	}
	if err := d.applyNetwork(true); err != nil {
		ne := netErrInfo(err)
		return &ErrorInfo{
			Stage: "network", Kind: ne.Kind, Cause: cause + "；" + what + "且核心已恢复，但接管未恢复: " + d.errCause(err),
			Retryable: true, Hint: "执行 sb recover 重试接管",
			Detail: append([]string{cause}, ne.Detail...),
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	scopeOff := d.currentScope().Kind == netrules.ScopeOff
	ns, err := d.nr.Status(ctx)
	state := "unknown"
	detail := []string{cause}
	if ns != nil {
		state = ns.State
		detail = append(detail, ns.Detail...)
	}
	ok := err == nil && ns != nil
	if ok {
		if scopeOff {
			ok = ns.State == "down" && !ns.Up()
		} else {
			ok = ns.Up() && scopeMatches(ns.Scope, d.st.Desired)
		}
	}
	if !ok {
		d.st.Network.State = state
		persistState(d)
		return &ErrorInfo{
			Stage: "network.verify", Cause: cause + "；" + what + "并已重启核心，但网络状态待核验: " + state,
			Retryable: true, Hint: "执行 sb status 或 sb recover 核验接管",
			Detail: detail,
		}
	}
	d.st.Network.State = state
	d.st.LastVerified = time.Now().Unix()
	if perr := persistState(d); perr != nil {
		return &ErrorInfo{
			Stage: "state.write", Cause: cause + "；" + what + "并已恢复旧服务，但状态落盘失败: " + perr.Error(),
			Retryable: true, Hint: "检查 run 目录权限；执行 sb status 查看实际状态", Detail: []string{cause},
		}
	}
	d.log.Log("service", "warn", "已恢复旧服务(%s): %s", what, cause)
	return &ErrorInfo{
		Stage: "config.verify", Cause: cause + "；" + what + "并恢复旧服务",
		Retryable: true, Hint: "检查配置后重试 sb update", Detail: []string{cause},
	}
}

// cmdPanel switches the admin panel and reports the real outcome. The derived
// configuration for the new setting is validated with the real core before
// anything changes; an unchanged derived file or an unchanged setting never
// restarts the core; a failure restores the previous setting and the service.
func (d *daemon) cmdPanel(on bool) *Response {
	old := d.st.Desired.Panel
	if old == on {
		// Same intent: never restart for it.
		return &Response{OK: true, Revision: d.st.Revision, Output: fmt.Sprintf("panel=%t\nunchanged=true\n", on) + d.stateLines("unchanged")}
	}
	body, rerr := os.ReadFile(d.p.Config)
	var cand *derivedCandidate
	if rerr == nil {
		var cerr error
		cand, cerr = prepareDerived(d.p, body, on, d.st.Desired.Mode == "hybrid")
		if cerr != nil {
			ce := core.AsCheckError(cerr)
			return &Response{OK: false, Revision: d.st.Revision, Output: fmt.Sprintf("panel=%t\n", old) + d.stateLines("unchanged"),
				Error: &ErrorInfo{Stage: ce.Stage, Cause: "面板开关未生效: " + ce.Cause, Retryable: ce.Retryable, Hint: ce.Hint}}
		}
		defer cand.cleanup()
		if _, xerr := d.checkDerived(cand.path); xerr != nil {
			ce := core.AsCheckError(xerr)
			d.log.Log("service", "warn", "面板开关的派生配置被拒绝: %s", core.CheckFailureLog(ce.ExitCode, ce.Line))
			return &Response{OK: false, Revision: d.st.Revision, Output: fmt.Sprintf("panel=%t\n", old) + d.stateLines("unchanged"),
				Error: &ErrorInfo{Stage: ce.Stage, Cause: "面板开关未生效：派生运行配置校验失败: " + ce.Cause, Retryable: ce.Retryable, Hint: ce.Hint}}
		}
	}
	// Same derived content: keep the intent, do not restart anything.
	if cand != nil {
		if cur, rerr := os.ReadFile(d.p.Effective); rerr == nil && string(cur) == string(cand.data) {
			d.st.Desired.Panel = on
			if perr := persistState(d); perr != nil {
				d.st.Desired.Panel = old
				return &Response{OK: false, Revision: d.st.Revision, Output: fmt.Sprintf("panel=%t\n", old) + d.stateLines("unchanged"),
					Error: &ErrorInfo{Stage: "state.write", Cause: "保存面板设置失败: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限"}}
			}
			return &Response{OK: true, Revision: d.st.Revision, Output: fmt.Sprintf("panel=%t\nunchanged=true\n", on) + d.stateLines("unchanged")}
		}
	}
	d.st.Desired.Panel = on
	if perr := persistState(d); perr != nil {
		d.st.Desired.Panel = old
		return &Response{OK: false, Revision: d.st.Revision, Output: fmt.Sprintf("panel=%t\n", old) + d.stateLines("unchanged"),
			Error: &ErrorInfo{Stage: "state.write", Cause: "保存面板设置失败: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限"}}
	}
	if err := d.rebuildEffective(); err != nil {
		return d.panelFailed(old, &ErrorInfo{Stage: "config.effective", Cause: "面板开关失败: 生成运行配置失败: " + err.Error(),
			Retryable: true, Hint: "执行 sb rollback config"}, false)
	}
	if !d.st.Desired.Running || !d.sup.Running() {
		return &Response{OK: true, Revision: d.st.Revision, Output: fmt.Sprintf("panel=%t\n", on) + d.stateLines("unchanged") + "note=核心未运行，仅保存面板设置\n"}
	}
	if ei := d.replaceCore(core.ReasonConfigReplace); ei != nil {
		return d.panelFailed(old, ei, true)
	}
	d.st.LastVerified = time.Now().Unix()
	if perr := persistState(d); perr != nil {
		return &Response{OK: false, Revision: d.st.Revision, Output: fmt.Sprintf("panel=%t\n", on) + d.stateLines("unchanged"),
			Error: &ErrorInfo{Stage: "state.write", Cause: "面板已生效但状态落盘失败: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限；执行 sb status 查看实际状态"}}
	}
	return &Response{OK: true, Revision: d.st.Revision, Output: fmt.Sprintf("panel=%t\n", on) + d.stateLines("unchanged") + fmt.Sprintf("core.pid=%d\n", d.sup.PID())}
}

// panelFailed restores the previous panel setting; when the service had already
// been disturbed it is brought back with the restored derived configuration.
func (d *daemon) panelFailed(old bool, base *ErrorInfo, disturbed bool) *Response {
	d.st.Desired.Panel = old
	line := fmt.Sprintf("panel=%t\n", old)
	if err := d.rebuildEffective(); err != nil {
		return &Response{OK: false, Revision: d.st.Revision, Output: line + d.stateLines("unchanged"),
			Error: &ErrorInfo{Stage: "config.effective", Cause: base.Cause + "；恢复上一次面板配置失败: " + err.Error(),
				Retryable: true, Hint: "执行 sb rollback config 或手动修正 config.json"}}
	}
	persistState(d)
	if !disturbed || !d.st.Desired.Running {
		return &Response{OK: false, Revision: d.st.Revision, Output: line + d.stateLines("unchanged"), Error: base}
	}
	// A core that is still serving keeps running: only the takeover is restored.
	ei := d.restoreRunningService("面板设置已恢复", base.Cause, !d.sup.Running())
	return &Response{OK: false, Revision: d.st.Revision, Output: line + d.stateLines("unchanged"), Error: ei}
}

// validateCandidateBody derives and validates arbitrary configuration content for
// the given panel setting without touching any live file.
func (d *daemon) validateCandidateBody(body []byte, panelOn bool) *ErrorInfo {
	cand, cerr := prepareDerived(d.p, body, panelOn, d.st.Desired.Mode == "hybrid")
	if cerr != nil {
		ce := core.AsCheckError(cerr)
		return &ErrorInfo{Stage: ce.Stage, Cause: ce.Cause, Retryable: ce.Retryable, Hint: ce.Hint}
	}
	defer cand.cleanup()
	if _, xerr := d.checkDerived(cand.path); xerr != nil {
		ce := core.AsCheckError(xerr)
		d.log.Log("service", "warn", "候选取代配置被拒绝: %s", core.CheckFailureLog(ce.ExitCode, ce.Line))
		return &ErrorInfo{Stage: ce.Stage, Cause: ce.Cause, Retryable: ce.Retryable, Hint: ce.Hint}
	}
	return nil
}

// rollbackConfigKeepingPrevious restores config.json.bak and keeps the previous
// config.json as the new backup, so neither the good file nor the backup is ever
// lost. A derived config that cannot be rebuilt puts the previous files back.
func (d *daemon) rollbackConfigKeepingPrevious() error {
	bak, err := os.ReadFile(d.p.ConfigBak)
	if err != nil {
		return err
	}
	prev, _ := os.ReadFile(d.p.Config)
	if err := store.WriteFileAtomic(d.p.Config, bak, 0o600); err != nil {
		return err
	}
	if err := d.rebuildEffective(); err != nil {
		// Put the previous (working) configuration back: never leave a file on
		// disk that cannot even be derived.
		if len(prev) > 0 {
			_ = store.WriteFileAtomic(d.p.Config, prev, 0o600)
		}
		_ = d.rebuildEffective()
		return err
	}
	if len(prev) > 0 {
		if err := store.WriteFileAtomic(d.p.ConfigBak, prev, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// swapCoreKeepingBackup swaps core and core.bak so the backup is never lost and
// the same call undoes the swap.
func swapCoreKeepingBackup(p config.Paths) error {
	bak, err := os.ReadFile(p.CoreBak)
	if err != nil {
		return err
	}
	prev, perr := os.ReadFile(p.Core)
	if err := store.WriteFileAtomic(p.Core, bak, 0o755); err != nil {
		return err
	}
	if perr == nil {
		if err := store.WriteFileAtomic(p.CoreBak, prev, 0o755); err != nil {
			return err
		}
	}
	return nil
}
