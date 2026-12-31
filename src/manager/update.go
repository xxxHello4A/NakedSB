// Configuration update transaction: download, validate, atomic switch, core
// replacement and the verification window that rolls back - and restores the
// old service - when the new configuration does not survive.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/store"
)

// pendingVerify is the verification window of a freshly applied configuration:
// the new core must stay alive until the deadline, otherwise the previous
// configuration and service are restored.
type pendingVerify struct {
	gen      int64
	deadline time.Time
	reply    chan *Response
	opID     string
	okOutput string
	okJSON   []byte
}

// ------------------------------------------------------------------ the deadline

// updateInterval returns the configured auto-update interval (minutes →
// duration), falling back to 24 hours if the in-memory value is out of range.
func (d *daemon) updateInterval() time.Duration {
	mins := d.st.Desired.AutoUpdateInterval
	if mins < store.MinAutoUpdateInterval || mins > store.MaxAutoUpdateInterval {
		mins = store.DefaultAutoUpdateInterval
	}
	return time.Duration(mins) * time.Minute
}

// armUpdate arms the auto-update timer (only when it is not armed yet).
func (d *daemon) armUpdate() {
	if d.nextUpdateAt.IsZero() {
		d.nextUpdateAt = time.Now().Add(d.updateInterval())
	}
}

// rearmUpdate resets the auto-update deadline from now. It is used when the
// user changes the interval while auto-update and the service are active, so a
// shorter interval takes effect immediately instead of after the old deadline.
func (d *daemon) rearmUpdate() {
	d.nextUpdateAt = time.Now().Add(d.updateInterval())
}

// advanceUpdate moves the deadline forward by one interval, anchored on the
// previous deadline instead of "now" so the schedule never drifts with the
// duration of an update. It is called from exactly one place (the timer
// expiry); a manual update never touches the anchor.
func (d *daemon) advanceUpdate() {
	now := time.Now()
	step := d.updateInterval()
	if d.nextUpdateAt.IsZero() {
		d.nextUpdateAt = now.Add(step)
		return
	}
	for !d.nextUpdateAt.After(now) {
		d.nextUpdateAt = d.nextUpdateAt.Add(step)
	}
}

// ------------------------------------------------------------------- the update

// startUpdate performs the download off the event loop; the switch itself runs
// in the loop so the single-writer guarantee holds. It is single-flight and
// safe without a caller (the daily update).
// updatesAllowed reports whether a new configuration may be written right now.
func (d *daemon) updatesAllowed() bool {
	return d.blocked == nil && !d.moduleDisabled && d.exitAt.IsZero() &&
		!d.moduleFlagExists("disable") && !d.moduleFlagExists("remove")
}

func (d *daemon) startUpdate(opID string, reply chan *Response) {
	if !d.updatesAllowed() {
		d.log.Log("service", "warn", "当前状态不允许更新，已拒绝")
		respond(reply, &Response{OK: false, OpID: opID, Error: &ErrorInfo{Stage: "service.busy", Cause: "当前服务处于阻塞、停用或退出状态，不能更新配置", Retryable: true, Hint: "先处理遗留进程、模块标记或停止请求"}})
		return
	}
	if d.updating {
		d.log.Log("service", "info", "已有更新在进行，跳过本次触发")
		respond(reply, &Response{OK: false, OpID: opID, Error: &ErrorInfo{Stage: "config.download", Cause: "已有更新在进行", Retryable: true, Hint: "稍后查看 sb status"}})
		return
	}
	if d.pending != nil {
		// The previous configuration is still inside its verification window:
		// starting another update would orphan that caller's reply.
		d.log.Log("service", "info", "上一份配置仍在核验窗口内，跳过本次触发")
		respond(reply, &Response{OK: false, OpID: opID, Error: &ErrorInfo{Stage: "config.verify", Cause: "上一份配置仍在核验窗口内", Retryable: true, Hint: "稍后重试或执行 sb status 查看结果"}})
		return
	}
	link := config.Remote(d.p)
	if link == "" {
		what := "更新"
		if opID == "auto" {
			what = "自动更新"
		}
		d.log.Log("service", "warn", "%s跳过：尚未保存远程链接", what)
		respond(reply, &Response{OK: false, OpID: opID, Error: &ErrorInfo{Stage: "config.download", Cause: "尚未保存远程链接", Retryable: false, Hint: "执行 sb save-url <BASE64URL>"}})
		return
	}
	d.ensureMaps()
	d.updating = true
	tok := d.nextToken()
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	// Start snapshot travels with the operation itself: no daemon-wide table,
	// no credentials held after the operation ends.
	d.ops[tok] = &asyncOp{token: tok, opID: opID, verb: "update", reply: reply, cancel: cancel,
		source: newSourceTicket(d.st, link), sourceOK: true}
	// The panel setting is captured here, in the loop: the goroutine never reads
	// the daemon state. It prepares and validates a *private* derived candidate
	// (temporary directory, never config.json.new); only the loop writes live
	// files, and only after the token check in onUpdateDone.
	hybrid := d.st.Desired.Mode == "hybrid"
	panelOn := d.st.Desired.Panel
	go func() {
		defer cancel()
		body, err := d.doFetch(ctx, link)
		if err != nil {
			d.deliver(opResult{kind: opUpdate, opID: opID, token: tok, reply: reply,
				err: &ErrorInfo{Stage: "config.download", Cause: err.Error(), Retryable: true, Hint: "检查链接与网络后重试"}})
			return
		}
		if _, perr := config.Parse(body); perr != nil {
			d.deliver(opResult{kind: opUpdate, opID: opID, token: tok, reply: reply,
				err: &ErrorInfo{Stage: "config.validate", Cause: perr.Error(), Retryable: false, Hint: "链接内容不符合 NakedSB 配置结构"}})
			return
		}
		cand, cerr := prepareDerived(d.p, body, panelOn, hybrid)
		if cerr != nil {
			ce := core.AsCheckError(cerr)
			d.deliver(opResult{kind: opUpdate, opID: opID, token: tok, reply: reply,
				err: &ErrorInfo{Stage: ce.Stage, Cause: "无法生成运行配置: " + ce.Cause, Retryable: ce.Retryable, Hint: ce.Hint}})
			return
		}
		info, xerr := d.checkDerived(cand.path)
		if xerr != nil {
			cand.cleanup()
			ce := core.AsCheckError(xerr)
			d.log.Log("service", "warn", "候选配置被拒绝: %s", core.CheckFailureLog(ce.ExitCode, ce.Line))
			d.deliver(opResult{kind: opUpdate, opID: opID, token: tok, reply: reply,
				err: &ErrorInfo{Stage: "core.check", Cause: ce.Cause, Retryable: false, Hint: "旧配置未更改；检查配置字段"}})
			return
		}
		defer cand.cleanup()
		if ctx.Err() != nil {
			d.deliver(opResult{kind: opUpdate, token: tok, reply: reply, err: &ErrorInfo{Stage: "config.timeout", Cause: "候选校验超时", Retryable: true}})
			return
		}
		// Only immutable metadata crosses the channel. Never share staging files.
		d.deliver(opResult{candidate: &derivedCandidate{panelOn: panelOn}, kind: opUpdate, opID: opID, token: tok, reply: reply, data: body, info: info})
	}()
}

// onUpdateDone applies the result of an update in the event loop. A result
// whose operation was invalidated in the meantime is discarded.
//
// The transaction validates the *derived* run configuration in a temporary
// directory before anything live changes, withdraws the takeover (and proves it
// gone) before the old core process is stopped, and rolls the old configuration
// and service back on every failure class. The reply always states the real
// final state of configuration, process and takeover.
func (d *daemon) onUpdateDone(res opResult) {
	op := d.ops[res.token]
	cand := res.candidate
	if op == nil {
		// A late result of an operation that is no longer booked: its private
		// candidate is dropped and nothing of the daemon is touched.
		if cand != nil {
			cand.cleanup()
		}
		return
	}
	delete(d.ops, res.token)
	if op.cancel != nil {
		op.cancel()
	}
	if op.cancelled {
		// The caller was already answered when the operation was invalidated. A
		// cancelled result must not release the single-flight flag of a newer
		// update, and its candidate is cleaned up.
		if cand != nil {
			cand.cleanup()
		}
		return
	}
	d.updating = false
	if !d.updatesAllowed() {
		if cand != nil {
			cand.cleanup()
		}
		d.log.Log("service", "warn", "更新结果到达时服务已阻塞、停用或退出，已丢弃")
		respond(res.reply, &Response{OK: false, OpID: res.opID, Revision: d.st.Revision,
			Output: "update=discarded\n" + d.stateLines("unchanged"), Error: &ErrorInfo{
				Stage: "service.busy", Cause: "更新结果已丢弃：当前服务处于阻塞、停用或退出状态", Retryable: true, Hint: "重新启动服务后再更新"}})
		return
	}
	// The result is only valid for the source version, the configuration
	// generation and the link the download started from. A link saved (or saved
	// back to the same address) or a configuration committed in the meantime
	// makes this result stale: it must not write the configuration, the backup,
	// the error record or any timestamp, so the check comes before both the
	// failure and the success path.
	source, booked := op.source, op.sourceOK
	op.sourceOK = false
	reason := "缺少来源快照"
	if booked {
		reason = d.staleSourceReason(source)
	}
	if reason != "" {
		if cand != nil {
			cand.cleanup()
		}
		d.log.Log("service", "info", "更新结果已作废: %s source.version=%d", reason, d.st.Config.SourceVersion)
		respond(res.reply, &Response{OK: false, OpID: res.opID, Revision: d.st.Revision,
			Output: "update=discarded\n" + d.stateLines("unchanged"), Error: &ErrorInfo{
				Stage: "config.source", Cause: "更新结果已作废：" + reason, Retryable: true, Hint: "重新执行 sb update"}})
		return
	}
	if res.err != nil {
		if cand != nil {
			cand.cleanup()
		}
		d.st.Config.LastError = &res.err.Cause
		persistState(d)
		d.log.Log("service", "warn", "更新失败: %s: %s", res.err.Stage, res.err.Cause)
		respond(res.reply, &Response{OK: false, OpID: res.opID, Revision: d.st.Revision,
			Output: "update=failed\n" + d.stateLines("unchanged"), Error: res.err})
		return
	}
	fail := func(ei *ErrorInfo, cfg string) {
		respond(res.reply, &Response{OK: false, OpID: res.opID, Revision: d.st.Revision,
			Output: "update=failed\n" + d.stateLines(cfg), Error: ei})
	}
	if cand == nil || res.info == nil {
		// No validated candidate: never commit anything.
		fail(&ErrorInfo{Stage: "core.check", Cause: "候选配置未通过校验", Retryable: true, Hint: "重新执行 sb update"}, "unchanged")
		return
	}
	defer cand.cleanup()
	// Same content: nothing to restart and nothing live is written.
	if old, err := os.ReadFile(d.p.Config); err == nil && string(old) == string(res.data) {
		_ = os.Remove(d.p.ConfigNew)
		d.refreshConfigMeta()
		respond(res.reply, &Response{OK: true, OpID: res.opID, Revision: d.st.Revision,
			Output: "update=unchanged\nconfig.generation=" + strconv.FormatInt(d.st.Config.Generation, 10) + "\n" + d.stateLines("unchanged")})
		return
	}

	// 1) The candidate was derived and checked off the loop; re-check only when
	//    the panel setting changed while the download was running.
	if cand.panelOn != d.st.Desired.Panel {
		c2, c2err := prepareDerived(d.p, res.data, d.st.Desired.Panel, d.st.Desired.Mode == "hybrid")
		if c2err != nil {
			_ = os.Remove(d.p.ConfigNew)
			ce := core.AsCheckError(c2err)
			fail(&ErrorInfo{Stage: ce.Stage, Cause: "无法生成运行配置: " + ce.Cause, Retryable: ce.Retryable, Hint: ce.Hint}, "unchanged")
			return
		}
		if _, xerr := d.checkDerived(c2.path); xerr != nil {
			c2.cleanup()
			_ = os.Remove(d.p.ConfigNew)
			ce := core.AsCheckError(xerr)
			d.log.Log("service", "warn", "派生运行配置被拒绝: %s", core.CheckFailureLog(ce.ExitCode, ce.Line))
			fail(&ErrorInfo{Stage: "core.check", Cause: "派生运行配置校验失败: " + ce.Cause, Retryable: ce.Retryable,
				Hint: "旧配置未更改；检查配置字段"}, "unchanged")
			return
		}
		c2.cleanup()
	}
	// The token was checked above: only now is config.json.new written, so a
	// late or cancelled operation can never pollute a newer one. The source is
	// re-checked immediately before the commit as well: nothing between the two
	// checks can save a link, but the commit point is the one that matters.
	if reason := d.staleSourceReason(source); reason != "" {
		fail(&ErrorInfo{Stage: "config.source", Cause: "更新结果已作废：" + reason, Retryable: true, Hint: "重新执行 sb update"}, "unchanged")
		return
	}
	if werr := store.WriteFileAtomic(d.p.ConfigNew, res.data, 0o600); werr != nil {
		fail(&ErrorInfo{Stage: "config.write", Cause: "写入候选配置失败: " + werr.Error(), Retryable: true, Hint: "检查 config 目录权限"}, "unchanged")
		return
	}

	// 2) A running service: withdraw the takeover first. A failure here must
	//    leave the old configuration and the old core exactly as they are.
	live := d.st.Desired.Running && d.sup.Running()
	if live {
		if err := d.withdrawTakeover(); err != nil {
			_ = os.Remove(d.p.ConfigNew)
			ne := netErrInfo(err)
			ne.Cause = "更新已中止：撤销接管失败，旧配置与旧核心保持不变: " + d.errCause(err)
			ne.Detail = append(ne.Detail, "update aborted before any live change")
			fail(ne, "unchanged")
			return
		}
	}
	// From here on the takeover is down; put it back if the switch is aborted.
	restoreTakeover := func() {
		if live {
			if err := d.applyNetwork(true); err != nil {
				d.log.Log("net", "error", "更新中止后恢复接管失败: %s", d.errCause(err))
			}
		}
	}
	// 3) Keep the previous configuration, then switch atomically.
	if err := d.backupConfig(); err != nil {
		_ = os.Remove(d.p.ConfigNew)
		restoreTakeover()
		fail(&ErrorInfo{Stage: "config.backup", Cause: "备份旧配置失败: " + err.Error(), Retryable: true, Hint: "检查 config 目录权限"}, "unchanged")
		return
	}
	if err := os.Rename(d.p.ConfigNew, d.p.Config); err != nil {
		restoreTakeover()
		fail(&ErrorInfo{Stage: "config.replace", Cause: "替换配置失败: " + err.Error(), Retryable: true, Hint: "检查 config 目录权限"}, "unchanged")
		return
	}
	if err := d.rebuildEffective(); err != nil {
		_ = d.rollbackConfig()
		restoreTakeover()
		fail(&ErrorInfo{Stage: "config.effective", Cause: "生成运行配置失败: " + err.Error(), Retryable: true, Hint: "执行 sb rollback config"}, "rolled_back")
		return
	}
	// The applied configuration changed: results of earlier reads are stale.
	d.invalidateOps("配置已更新")
	prevGen, prevAt, prevErr := d.st.Config.Generation, d.st.Config.UpdatedAt, d.st.Config.LastError
	d.st.Config.Generation++
	d.st.Config.UpdatedAt = time.Now().Unix()
	d.st.Config.SourceSaved = true
	d.st.Config.LastError = nil
	if perr := persistState(d); perr != nil {
		// The commit point failed: undo the switch instead of reporting success.
		if rerr := d.rollbackConfig(); rerr != nil {
			d.st.Config.Generation, d.st.Config.UpdatedAt, d.st.Config.LastError = prevGen, prevAt, prevErr
			restoreTakeover()
			fail(&ErrorInfo{Stage: "state.write", Cause: "保存状态失败且配置回滚失败，需人工处理: " + perr.Error() + " / " + rerr.Error(),
				Retryable: false, Hint: "手动把 " + d.p.ConfigBak + " 恢复到 config.json 后执行 sb restart"}, "rollback_failed")
			return
		}
		d.st.Config.Generation, d.st.Config.UpdatedAt, d.st.Config.LastError = prevGen, prevAt, prevErr
		restoreTakeover()
		fail(&ErrorInfo{Stage: "state.write", Cause: "保存状态失败，已撤销配置切换: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限后重试"}, "rolled_back")
		return
	}
	d.log.Log("service", "info", "配置已切换 generation=%d version=%s", d.st.Config.Generation, res.info.Version)

	out := fmt.Sprintf("update=ok\nconfig.generation=%d\ncore.version=%s\n", d.st.Config.Generation, res.info.Version)
	js, _ := marshalJSON(map[string]any{
		"update": "ok", "config_generation": d.st.Config.Generation, "core_version": res.info.Version,
	})
	if live {
		// 4) Replace the core so the new configuration is loaded. The old
		//    process is only stopped now, with the takeover already withdrawn.
		// The transaction owns the recovery while the new generation starts.
		resetSwitch := enterSwitch(d)
		d.shutdownCore(core.ReasonConfigReplace)
		if err := d.startCore(core.ReasonConfigReplace); err != nil {
			resetSwitch()
			ei := d.rollbackAndRestore("新配置下核心启动失败: " + d.errCause(err))
			fail(ei, configStateFor(ei))
			return
		}
		if ei := d.awaitReady(); ei != nil {
			resetSwitch()
			rei := d.rollbackAndRestore("新配置下核心未就绪: " + ei.Cause)
			fail(rei, configStateFor(rei))
			return
		}
		resetSwitch()
		// 5) The takeover has to be really installed: a failure is never success.
		if err := d.applyNetwork(true); err != nil {
			rei := d.rollbackAndRestore("新配置下接管失败: " + d.errCause(err))
			fail(rei, configStateFor(rei))
			return
		}
		// 6) The verification window checks generation, listeners, scope and the
		//    measured rules before the update is reported as final.
		d.pending = &pendingVerify{
			gen:      d.liveGen,
			deadline: time.Now().Add(verifyDelay),
			reply:    res.reply,
			opID:     res.opID,
			okOutput: out,
			okJSON:   js,
		}
		return
	}
	respond(res.reply, &Response{OK: true, OpID: res.opID, Revision: d.st.Revision,
		Output: out + d.stateLines("updated") + "note=核心未运行，仅保存并校验\n", JSON: js})
}

// finishPending resolves the verification window. A surviving generation is not
// enough: it must own the listeners, cover the desired scope and the rules have
// to be really there (and really gone for scope off). Otherwise the previous
// configuration and service return.
func (d *daemon) finishPending() {
	p := d.pending
	d.pending = nil
	if p == nil {
		return
	}
	fail := func(cause string) {
		ei := d.rollbackAndRestore(cause)
		respond(p.reply, &Response{OK: false, OpID: p.opID, Revision: d.st.Revision,
			Output: "update=failed\n" + d.stateLines(configStateFor(ei)), Error: ei})
	}
	// A user stop or restart that already took the service down: nothing to certify.
	if !d.st.Desired.Running {
		respond(p.reply, &Response{OK: false, OpID: p.opID, Revision: d.st.Revision,
			Output: "update=failed\n" + d.stateLines("rolled_back"), Error: &ErrorInfo{
				Stage: "config.verify", Cause: "配置验证无法完成：服务已被要求停止（配置已保存）", Retryable: false,
				Hint: "执行 sb status 查看当前状态"}})
		return
	}
	if d.liveGen != p.gen {
		// Another generation now owns the service (for example the user stopped or
		// restarted through an explicit path). A stale verification must never
		// roll back the newer task's configuration or network.
		respond(p.reply, &Response{OK: false, OpID: p.opID, Revision: d.st.Revision,
			Output: "update=discarded\n" + d.stateLines("unchanged"), Error: &ErrorInfo{
				Stage: "config.stale", Cause: "待核验的配置代次已被替换，未改动当前服务", Retryable: false,
				Hint: "执行 sb status 查看当前状态"}})
		return
	}
	if !d.sup.Running() {
		fail("新配置下核心未能保持运行")
		return
	}
	if !readyOwnedHook(d) {
		fail("新配置下核心未监听透明端口")
		return
	}
	if ei := d.verifyTakeover(); ei != nil {
		fail("新配置下接管核验失败: " + ei.Cause)
		return
	}
	d.st.LastVerified = time.Now().Unix()
	if perr := persistState(d); perr != nil {
		respond(p.reply, &Response{OK: false, OpID: p.opID, Revision: d.st.Revision,
			Output: "update=failed\n" + d.stateLines("updated"), Error: &ErrorInfo{
				Stage: "state.write", Cause: "配置已生效但状态落盘失败: " + perr.Error(), Retryable: true,
				Hint: "检查 run 目录权限；执行 sb status 查看实际状态"}})
		return
	}
	respond(p.reply, &Response{OK: true, OpID: p.opID, Revision: d.st.Revision,
		Output: p.okOutput + d.stateLines("updated"), JSON: p.okJSON})
}

// cancelPending resolves a verification window that cannot be concluded (user
// stop, restart). The caller is told exactly what happened.
func (d *daemon) cancelPending(cause string) {
	p := d.pending
	if p == nil {
		return
	}
	d.pending = nil
	respond(p.reply, &Response{OK: false, OpID: p.opID, Revision: d.st.Revision,
		Output: "update=cancelled\n" + d.stateLines("updated"),
		Error: &ErrorInfo{
			Stage:     "config.verify",
			Cause:     cause + "，配置验证已取消（新配置已保存）",
			Retryable: false,
			Hint:      "执行 sb status 查看当前状态",
		}})
}

// rollbackAndRestore restores the previous configuration *and* the previous
// service after a candidate configuration failed. The outcomes are kept apart on
// purpose, because the caller must know whether anything is running:
//
//	rollback failed            -> config.rollback, manual recovery needed
//	config back, core failed   -> core.restart
//	core back, takeover failed -> network
//	everything back but the network could not be verified -> network.verify
//	fully restored             -> config.verify (reported as a normal failure)
func (d *daemon) rollbackAndRestore(cause string) *ErrorInfo {
	if err := d.rollbackConfig(); err != nil {
		d.log.Log("service", "error", "配置回滚失败，需人工处理: %v", err)
		return &ErrorInfo{
			Stage: "config.rollback", Cause: cause + "；配置回滚失败，需人工处理: " + err.Error(),
			Retryable: false, Hint: "手动把 " + d.p.ConfigBak + " 恢复到 config.json 后执行 sb restart",
			Detail: []string{cause},
		}
	}
	d.st.Config.Generation++
	d.st.Config.UpdatedAt = time.Now().Unix()
	d.st.Config.LastError = &cause
	if perr := persistState(d); perr != nil {
		d.log.Log("service", "error", "回滚后写入状态失败: %v", perr)
	}
	return d.restoreRunningService("配置已回滚", cause, true)
}

func (d *daemon) refreshConfigMeta() {
	if data, err := os.ReadFile(d.p.Config); err == nil {
		if _, perr := config.Parse(data); perr == nil {
			d.st.Config.SourceSaved = true
		}
	}
	d.persist()
}

// ------------------------------------------------------------ config file helpers

// effectiveConfigPath returns the config file `sing-box check` should validate:
// run/effective.json when it exists, else config.json, else "" (no config to
// validate - which is a configuration problem, never a core problem).
func effectiveConfigPath(p config.Paths) string {
	for _, c := range []string{p.Effective, p.Config} {
		if st, err := os.Stat(c); err == nil && st.Mode().IsRegular() {
			return c
		}
	}
	return ""
}

// backupConfigAt keeps the previous configuration as config.json.bak.
func backupConfigAt(p config.Paths) error {
	if _, err := os.Stat(p.Config); err != nil {
		return nil
	}
	tmp := p.ConfigBak + ".tmp"
	_ = os.Remove(tmp)
	if err := os.Link(p.Config, tmp); err != nil {
		// Fall back to a copy when hardlinks are unavailable.
		data, rerr := os.ReadFile(p.Config)
		if rerr != nil {
			return rerr
		}
		if werr := store.WriteFileAtomic(tmp, data, 0o600); werr != nil {
			return werr
		}
	}
	if err := os.Rename(tmp, p.ConfigBak); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// rollbackConfigAt restores config.json.bak and re-derives the run config.
func rollbackConfigAt(p config.Paths, panelOn bool, log *Logger, hybrid bool) error {
	if _, err := os.Stat(p.ConfigBak); err != nil {
		return errors.New("尚无配置备份")
	}
	data, err := os.ReadFile(p.ConfigBak)
	if err != nil {
		return err
	}
	if err := store.WriteFileAtomic(p.Config, data, 0o600); err != nil {
		return err
	}
	return rebuildEffectiveAt(p, panelOn, log, hybrid)
}

// rebuildEffectiveAt regenerates run/effective.json from config.json.
func rebuildEffectiveAt(p config.Paths, panelOn bool, log *Logger, hybrid bool) error {
	data, err := os.ReadFile(p.Config)
	if err != nil {
		return err
	}
	doc, err := config.Parse(data)
	if err != nil {
		return err
	}
	secret, err := config.PanelSecret(p)
	if err != nil {
		return err
	}
	if log != nil {
		log.AddSecret(secret)
	}
	run, err := config.RuntimeBytes(p, doc, secret, panelOn, useIPv6(p), hybrid)
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(p.Effective, run, 0600)
}

// ensureEffectiveAt guarantees run/effective.json exists and matches
// config.json. It is called before every core start, so cleaning run/ followed
// by a start still works and a stale derived config is never used.
func ensureEffectiveAt(p config.Paths, panelOn bool, log *Logger, hybrid bool) error {
	if _, err := os.Stat(p.Config); err == nil {
		if err := rebuildEffectiveAt(p, panelOn, log, hybrid); err != nil {
			return &core.CheckError{Stage: "core.config", Cause: "无法从 config.json 派生运行配置: " + err.Error(),
				Hint: "执行 sb update 或 sb rollback config", Permanent: true}
		}
		data, rerr := os.ReadFile(p.Effective)
		if rerr != nil {
			return &core.CheckError{Stage: "core.config", Cause: "运行配置写入后仍不存在", Hint: "检查 run 目录权限", Permanent: true}
		}
		if derr := config.VerifyRuntime(data, hybrid); derr != nil {
			return &core.CheckError{Stage: "core.config", Cause: "派生运行配置校验失败: " + derr.Error(),
				Hint: "执行 sb update 或 sb rollback config", Permanent: true}
		}
		return nil
	}
	if b, err := os.ReadFile(p.Effective); err != nil || config.VerifyRuntime(b, hybrid) != nil {
		return &core.CheckError{Stage: "core.config", Cause: "缺少 config.json 且没有兼容的运行配置",
			Hint: "执行 sb update 下载并校验配置", Permanent: true}
	}
	return nil
}

func (d *daemon) backupConfig() error { return backupConfigAt(d.p) }

func (d *daemon) rollbackConfig() error {
	return rollbackConfigAt(d.p, d.st.Desired.Panel, d.log, d.st.Desired.Mode == "hybrid")
}

func (d *daemon) rebuildEffective() error {
	return rebuildEffectiveAt(d.p, d.st.Desired.Panel, d.log, d.st.Desired.Mode == "hybrid")
}

func (d *daemon) ensureEffective() error {
	return ensureEffectiveAt(d.p, d.st.Desired.Panel, d.log, d.st.Desired.Mode == "hybrid")
}
