// CLI/IPC request handling. Everything that mutates state runs in the event
// loop; the slow read-only commands (core-check, config-info/config-check,
// doctor, status) run in a controlled goroutine and are applied back by
// operation token, so a slow read never blocks the loop and a stale result never
// races the state.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

// readOpTimeout bounds a slow read-only command.
const readOpTimeout = 120 * time.Second

// slowReadVerbs are executed off the event loop. They are read-only and
// on-demand: probe touches the network for at most a few seconds and never
// changes state or rules, core-list only reads two directories.
var slowReadVerbs = map[string]bool{
	"status": true, "doctor": true, "core-check": true, "core-info": true,
	"config-check": true, "config-info": true, "probe": true, "core-list": true,
}

// pendingBlockedVerbs mutate the running configuration, service or source
// while a new configuration is inside its verification window. They are
// rejected with service.busy; stop keeps priority and cancels the window.
var pendingBlockedVerbs = map[string]bool{
	"mode": true, "start": true, "restart": true, "recover": true, "save-url": true,
	"update": true, "rollback": true, "scope": true, "scope-apps": true,
	"panel": true, "autostart": true, "auto-update": true, "auto-update-interval": true,
	"tether": true, "core-install": true,
}

// dispatch routes one request. The return value asks the loop to exit.
func (d *daemon) dispatch(r *req) bool {
	verb, args := r.req.Verb, r.req.Args
	if d.blocked != nil && verb != "stop" && !slowReadVerbs[verb] && verb != "logs" {
		r.reply <- &Response{Error: &ErrorInfo{Stage: "core.orphan", Cause: "遗留核心尚未安全交还", Hint: "先核对旧进程和网络租约，再执行停止"}}
		return false
	}
	if slowReadVerbs[verb] {
		d.startReadOp(verb, args, r.reply)
		return false
	}
	if d.pending != nil && pendingBlockedVerbs[verb] {
		r.reply <- &Response{Error: &ErrorInfo{Stage: "service.busy", Cause: "正在核验新配置，请等待完成或先停止服务", Retryable: true, Hint: "稍后重试；读取状态与日志不受影响"}}
		return false
	}
	switch verb {
	case "mode":
		r.reply <- &Response{Error: modeBusy()}
	case "start":
		r.reply <- d.cmdStart()
	case "stop":
		r.reply <- d.cmdStop()
	case "restart":
		r.reply <- d.restartService()
	case "recover":
		r.reply <- d.recoverTakeover()
	case "logs":
		r.reply <- d.cmdLogs(args)
	case "save-url":
		r.reply <- d.cmdSaveURL(args)
	case "update":
		d.startUpdate("update", r.reply)
	case "rollback":
		r.reply <- d.cmdRollback(args)
	case "scope":
		r.reply <- d.cmdScope(args)
	case "scope-apps":
		r.reply <- d.cmdScopeApps(args)
	case "tether":
		r.reply <- d.cmdTether(args)
	case "core-install":
		r.reply <- d.cmdCoreInstall(args)
	case "autostart":
		r.reply <- d.cmdToggle(args, "autostart")
	case "auto-update":
		r.reply <- d.cmdToggle(args, "auto-update")
	case "auto-update-interval":
		r.reply <- d.cmdAutoUpdateInterval(args)
	case "panel":
		r.reply <- d.cmdToggle(args, "panel")
	case "panel-secret":
		r.reply <- d.cmdPanelSecret()
	case "ui-scale":
		r.reply <- d.cmdUIScale(args)
	case "stop-daemon":
		r.reply <- &Response{OK: true}
		return true
	default:
		r.reply <- &Response{OK: false, Error: &ErrorInfo{Stage: "cli", Cause: "未知命令 " + verb, Retryable: false, Hint: "执行 sb help"}}
	}
	return false
}

func hasFlag(args []string, flag string) bool {
	for _, a := range args {
		if a == flag {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------- slow read path

// readSnapshot is everything a slow read needs from the daemon. It is a deep
// copy so the reader goroutine never touches the daemon's mutable state.
type readSnapshot struct {
	st          store.State
	coreRunning bool
	corePID     int
}

// snapshotState copies the state document so readers cannot observe a write in
// progress and the loop cannot observe a reader.
func snapshotState(st store.State) store.State {
	c := st
	c.Desired.UIDs = append([]int(nil), st.Desired.UIDs...)
	c.UIDEntries = append([]store.UIDEntry(nil), st.UIDEntries...)
	if st.Config.LastError != nil {
		v := *st.Config.LastError
		c.Config.LastError = &v
	}
	if st.Retry.Core.Reason != nil {
		v := *st.Retry.Core.Reason
		c.Retry.Core.Reason = &v
	}
	if st.Retry.Network.Reason != nil {
		v := *st.Retry.Network.Reason
		c.Retry.Network.Reason = &v
	}
	if st.Network.Detail != nil {
		v := *st.Network.Detail
		c.Network.Detail = &v
	}
	return c
}

func (d *daemon) readSnapshot() readSnapshot {
	return readSnapshot{st: snapshotState(d.st), coreRunning: d.sup.Running(), corePID: d.sup.PID()}
}

// startReadOp runs a slow read-only command off the event loop.
func (d *daemon) startReadOp(verb string, args []string, reply chan *Response) {
	d.ensureMaps()
	argsCopy := append([]string(nil), args...)
	env := d.readEnv()
	snap := d.readSnapshot()
	tok := d.nextToken()
	ctx, cancel := context.WithTimeout(context.Background(), readOpTimeout)
	d.ops[tok] = &asyncOp{token: tok, verb: verb, reply: reply, cancel: cancel}
	go func() {
		defer cancel()
		resp := runReadOp(ctx, env, verb, argsCopy, snap)
		d.deliver(opResult{kind: opCmd, token: tok, verb: verb, resp: resp, reply: reply})
	}()
}

// onCmdDone applies (or discards) the result of a slow read.
func (d *daemon) onCmdDone(res opResult) {
	op := d.ops[res.token]
	if op == nil {
		return
	}
	delete(d.ops, res.token)
	if op.cancel != nil {
		op.cancel()
	}
	if op.cancelled {
		// The caller was answered when the operation was invalidated.
		return
	}
	respond(res.reply, res.resp)
}

// runReadOp renders a read-only command. It only touches its own snapshot and
// the read-only data plane; anything that can take long (iptables reads, core
// probes, an 8 MiB config parse) happens here, off the loop.
func runReadOp(ctx context.Context, env readEnv, verb string, args []string, snap readSnapshot) *Response {
	wantJSON := hasFlag(args, "--json")
	switch verb {
	case "status":
		ns, err := env.nr.Status(ctx)
		if err != nil {
			ns = nil
		}
		doc := describe(env.p, snap.st, snap.coreRunning, snap.corePID, ns)
		js, _ := marshalJSON(doc)
		if wantJSON {
			return &Response{OK: true, Revision: snap.st.Revision, JSON: js, Output: statusText(doc)}
		}
		return &Response{OK: true, Revision: snap.st.Revision, Output: statusText(doc), JSON: js}
	case "doctor":
		rep := buildDoctor(ctx, env.p, snap.st, true, env.nr)
		js, _ := marshalJSON(rep)
		if wantJSON {
			return &Response{OK: true, Revision: snap.st.Revision, JSON: js, Output: doctorText(rep)}
		}
		return &Response{OK: rep.Ready, Revision: snap.st.Revision, Output: doctorText(rep), JSON: js}
	case "core-check":
		return coreCheckResponse(env)
	case "core-info":
		return coreInfoResponse(env, snap, wantJSON)
	case "config-check":
		return configCheckResponse(env.p, snap.st)
	case "config-info":
		return configInfoResponse(env.p, snap.st, wantJSON)
	case "probe":
		return probeResponse(env.p, wantJSON)
	case "core-list":
		return coreListResponse(env.p, wantJSON)
	}
	return &Response{OK: false, Error: &ErrorInfo{Stage: "cli", Cause: "未知命令 " + verb, Retryable: false}}
}

// ------------------------------------------------------------------- core verbs

// coreCheckResponse validates the core binary. The configuration check only runs
// when a configuration exists: "core usable, configuration missing" is reported
// as config.read and never as a broken core.
func coreCheckResponse(env readEnv) *Response {
	cfg := effectiveConfigPath(env.p)
	info, err := env.doCheckCore(env.p.Core, core.Options{DataRoot: env.p.DataRoot, Config: cfg})
	if err != nil {
		ce := core.AsCheckError(err)
		return &Response{OK: false, Error: &ErrorInfo{Stage: ce.Stage, Cause: ce.Cause, Retryable: ce.Retryable, Hint: ce.Hint}}
	}
	out := fmt.Sprintf("core=ok\nversion=%s\nversion_known=%t\nelf=%s\nsize=%d\nexec=ok\n", info.Version, info.VersionKnown, info.ELF, info.Size)
	if cfg == "" {
		return &Response{OK: false, Output: out + "config=missing\ncheck=skipped\n",
			Error: &ErrorInfo{Stage: "config.read", Cause: "核心可用，但缺少 config.json 与 run/effective.json", Retryable: false, Hint: "执行 sb update 下载并校验配置"}}
	}
	return &Response{OK: true, Output: out + "config=ok\ncheck=ok\n"}
}

// coreInfoResponse reports the on-disk core identity, including whether the
// version is actually known (a valid binary may not report one).
func coreInfoResponse(env readEnv, snap readSnapshot, wantJSON bool) *Response {
	info, err := core.InspectWith(env.p.Core, core.Options{Run: env.coreRun})
	if err != nil {
		ce := core.AsCheckError(err)
		return &Response{OK: false, Error: &ErrorInfo{Stage: ce.Stage, Cause: ce.Cause, Retryable: ce.Retryable, Hint: ce.Hint}}
	}
	out := fmt.Sprintf("core.path=%s\ncore.elf=%s\ncore.size=%d\ncore.mode=%s\ncore.version=%s\ncore.version_known=%t\ncore.running_version=%s\ncore.disk_sha256=%s\ncore.pid=%d\n",
		info.Path, info.ELF, info.Size, info.Mode, info.Version, info.VersionKnown, snap.st.Core.Version, info.SHA256, snap.corePID)
	js, _ := marshalJSON(map[string]any{"disk": info, "running_version": snap.st.Core.Version, "pid": snap.corePID, "loaded_path": env.p.Effective})
	if wantJSON {
		return &Response{OK: true, JSON: js, Output: out}
	}
	return &Response{OK: true, Output: out}
}

// ----------------------------------------------------------------- config verbs

// configSummaryOf reads and validates config.json. Missing and invalid are kept
// apart (config.read vs config.validate) because the WebUI reacts differently.
func configSummaryOf(p config.Paths, updatedAt int64) (config.Summary, *ErrorInfo) {
	data, err := os.ReadFile(p.Config)
	if err != nil {
		return config.Summary{}, &ErrorInfo{Stage: "config.read", Cause: "缺少 config.json", Retryable: false, Hint: "执行 sb update 下载并校验配置"}
	}
	doc, perr := config.Parse(data)
	if perr != nil {
		return config.Summary{}, &ErrorInfo{Stage: "config.validate", Cause: perr.Error(), Retryable: false, Hint: "执行 sb update 或 sb rollback config"}
	}
	v6 := useIPv6(p)
	if err := config.ValidateForStack(doc, v6); err != nil {
		return config.Summary{}, &ErrorInfo{Stage: "config.validate", Cause: err.Error()}
	}
	// Local rule-set files are checked against the real path set, so the
	// config-check verdict cannot diverge from the actual startup derivation.
	if err := config.CheckLocalRuleSets(p, doc); err != nil {
		return config.Summary{}, &ErrorInfo{Stage: "config.validate", Cause: err.Error()}
	}
	sum := config.SummarizeForStack(doc, len(data), updatedAt, v6)
	sum.Digest = config.Digest(data)
	return sum, nil
}

func configCheckResponse(p config.Paths, st store.State) *Response {
	sum, ei := configSummaryOf(p, st.Config.UpdatedAt)
	if ei != nil {
		return &Response{OK: false, Error: ei}
	}
	return &Response{OK: true, Output: fmt.Sprintf("config=ok\nnodes=%d\nfakeip=%t\nhijack_dns=%t\nrule_sets=%d\nsize=%d\n",
		sum.Nodes, sum.FakeIP, sum.HijackDNS, sum.RuleSets, sum.SizeBytes)}
}

func configInfoResponse(p config.Paths, st store.State, wantJSON bool) *Response {
	sum, ei := configSummaryOf(p, st.Config.UpdatedAt)
	if ei != nil {
		return &Response{OK: false, Error: ei}
	}
	out := fmt.Sprintf("source=%s\nupdated_at=%d\ngeneration=%d\nnodes=%d\nfakeip=%t\nhijack_dns=%t\nrule_sets=%d\nbytes=%d\ndigest=%s\n",
		config.RedactURL(config.Remote(p)), sum.UpdatedAt, st.Config.Generation, sum.Nodes, sum.FakeIP, sum.HijackDNS, sum.RuleSets, sum.SizeBytes, sum.Digest)
	js, _ := marshalJSON(sum)
	if wantJSON {
		return &Response{OK: true, JSON: js, Output: out}
	}
	return &Response{OK: true, Output: out}
}

// ------------------------------------------------------------------- misc verbs

func (d *daemon) cmdLogs(args []string) *Response {
	category, level, tail, ei := parseLogArgs(args)
	if ei != nil {
		return &Response{OK: false, Error: ei}
	}
	lines, err := d.log.Tail(category, level, tail)
	if err != nil {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "logs", Cause: err.Error(), Retryable: true}}
	}
	return &Response{OK: true, Output: strings.Join(lines, "\n") + "\n"}
}

// parseLogArgs reads the shared logs flags.
func parseLogArgs(args []string) (category, level string, tail int, ei *ErrorInfo) {
	category, tail = "service", 50
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--category":
			if i+1 < len(args) {
				category = args[i+1]
				i++
			}
		case "--level":
			if i+1 < len(args) {
				level = args[i+1]
				i++
			}
		case "--tail":
			if i+1 < len(args) {
				if n, err := strconv.Atoi(args[i+1]); err == nil && n > 0 {
					tail = n
				}
				i++
			}
		}
	}
	switch category {
	case "core", "service", "net":
	default:
		return "", "", 0, &ErrorInfo{Stage: "cli", Cause: "--category 只支持 core|service|net", Retryable: false}
	}
	return category, level, tail, nil
}

// decodeArg decodes a base64url argument (the WebUI passes binary-safe values).
func decodeArg(arg string) ([]byte, error) {
	if arg == "" {
		return nil, errors.New("缺少参数")
	}
	if b, err := base64.RawURLEncoding.DecodeString(arg); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(arg); err == nil {
		return b, nil
	}
	return nil, errors.New("参数不是合法的 base64url")
}

func (d *daemon) cmdSaveURL(args []string) *Response {
	if len(args) != 1 {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "cli", Cause: "save-url 需要且只接受一个 BASE64URL 参数", Retryable: false}}
	}
	raw, err := decodeArg(args[0])
	if err != nil {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "cli", Cause: err.Error(), Retryable: false, Hint: "WebUI 需传入 base64url 编码的 HTTPS 链接"}}
	}
	link := strings.TrimSpace(string(raw))
	if !config.ValidURL(link) {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "config.save", Cause: "仅接受 HTTPS 完整配置链接，不能带账号、密码或片段", Retryable: false, Hint: "只接受 HTTPS 完整链接，不带账号、密码或片段"}}
	}
	prevLink := config.Remote(d.p)
	prevSaved, prevVersion := d.st.Config.SourceSaved, d.st.Config.SourceVersion
	if err := config.SaveRemote(d.p, link); err != nil {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "config.save", Cause: err.Error(), Retryable: false, Hint: "只接受 HTTPS 完整链接，不带账号、密码或片段"}}
	}
	d.st.Config.SourceSaved = true
	if link != prevLink {
		// A different link is a new source. The version only moves forward, so a
		// download that started against the previous link stays invalid even
		// when the user later saves the old link again (A→B→A).
		d.st.Config.SourceVersion = prevVersion + 1
	}
	if perr := d.persist(); perr != nil {
		// A save-url that could not be committed must leave nothing behind:
		// the previous link and the previous source version come back.
		d.st.Config.SourceSaved, d.st.Config.SourceVersion = prevSaved, prevVersion
		if rerr := restoreRemoteSource(d.p, prevLink); rerr != nil {
			return &Response{OK: false, Revision: d.st.Revision, Error: &ErrorInfo{Stage: "state.write",
				Cause: "保存状态失败且恢复原远程链接失败: " + perr.Error() + " / " + rerr.Error(), Retryable: false, Hint: "重新执行 sb save-url"}}
		}
		return &Response{OK: false, Revision: d.st.Revision, Error: &ErrorInfo{Stage: "state.write",
			Cause: "保存状态失败，已恢复原远程链接: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限后重试"}}
	}
	// The source changed: in-flight downloads of the old link are answered as
	// cancelled now, and their late results are discarded by the commit path.
	cancelled := d.cancelStaleUpdates("远程链接已变更")
	d.log.Log("service", "info", "已保存远程配置链接 host=%s source.version=%d", config.RedactURL(link), d.st.Config.SourceVersion)
	out := fmt.Sprintf("save_url=ok\nhost=%s\n", config.RedactURL(link)) + sourceVersionLine(d.st.Config.SourceVersion)
	if cancelled > 0 {
		out += fmt.Sprintf("cancelled_updates=%d\n", cancelled)
	}
	return &Response{OK: true, Revision: d.st.Revision, Output: out}
}

func (d *daemon) cmdRollback(args []string) *Response {
	what := "config"
	if len(args) > 0 {
		what = args[0]
	}
	switch what {
	case "config":
		// A pending verification window belongs to the configuration being
		// replaced: cancel it before the rollback so its late timer is harmless.
		d.cancelPending("手动回滚配置，取消配置验证")
		if _, err := os.Stat(d.p.ConfigBak); err != nil {
			return &Response{OK: false, Revision: d.st.Revision, Output: "rollback=failed\n" + d.stateLines("unchanged"),
				Error: &ErrorInfo{Stage: "config.rollback", Cause: "尚无配置备份: " + err.Error(), Retryable: false, Hint: "确认存在 config.json.bak"}}
		}
		// Validate the backup by the real core check before a good config.json is
		// replaced: a rollback must never install a configuration that cannot run.
		bak, berr := os.ReadFile(d.p.ConfigBak)
		if berr != nil {
			return &Response{OK: false, Revision: d.st.Revision, Output: "rollback=failed\n" + d.stateLines("unchanged"),
				Error: &ErrorInfo{Stage: "config.rollback", Cause: "读取配置备份失败: " + berr.Error(), Retryable: true, Hint: "确认存在 config.json.bak"}}
		}
		if ei := d.validateCandidateBody(bak, d.st.Desired.Panel); ei != nil {
			return &Response{OK: false, Revision: d.st.Revision, Output: "rollback=failed\n" + d.stateLines("unchanged"), Error: ei}
		}
		if err := d.rollbackConfigKeepingPrevious(); err != nil {
			return &Response{OK: false, Revision: d.st.Revision, Output: "rollback=failed\n" + d.stateLines("unchanged"),
				Error: &ErrorInfo{Stage: "config.rollback", Cause: err.Error(), Retryable: false, Hint: "确认存在 config.json.bak"}}
		}
		d.st.Config.Generation++
		d.st.Config.UpdatedAt = time.Now().Unix()
		d.st.Config.LastError = nil
		if perr := persistState(d); perr != nil {
			return &Response{OK: false, Revision: d.st.Revision, Output: "rollback=failed\n" + d.stateLines("rolled_back"),
				Error: &ErrorInfo{Stage: "state.write", Cause: "回滚后保存状态失败: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限"}}
		}
		d.invalidateOps("配置已回滚")
		if ei := d.reloadConfig(core.ReasonConfigReplace); ei != nil {
			return &Response{OK: false, Revision: d.st.Revision, Output: "rollback=failed\n" + d.stateLines("rolled_back"), Error: ei}
		}
		return &Response{OK: true, Revision: d.st.Revision, Output: "rollback=config\n" + d.stateLines("rolled_back")}
	case "core":
		if _, err := os.Stat(d.p.CoreBak); err != nil {
			return &Response{OK: false, Revision: d.st.Revision, Output: "rollback=failed\n" + d.stateLines("unchanged"),
				Error: &ErrorInfo{Stage: "core.rollback", Cause: "没有核心备份", Retryable: false, Hint: "手动放回原核心"}}
		}
		if _, err := d.doCheckCore(d.p.CoreBak, core.Options{DataRoot: d.p.DataRoot, Config: effectiveConfigPath(d.p)}); err != nil {
			ce := core.AsCheckError(err)
			return &Response{OK: false, Revision: d.st.Revision, Output: "rollback=failed\n" + d.stateLines("unchanged"),
				Error: &ErrorInfo{Stage: "core.rollback", Cause: "备份核心校验失败: " + ce.Cause, Retryable: false}}
		}
		// Swap, so the previous core stays available as core.bak and the swap can
		// be undone when the replacement does not work.
		if err := swapCoreKeepingBackup(d.p); err != nil {
			return &Response{OK: false, Revision: d.st.Revision, Output: "rollback=failed\n" + d.stateLines("unchanged"),
				Error: &ErrorInfo{Stage: "core.rollback", Cause: err.Error(), Retryable: true}}
		}
		d.invalidateOps("核心已回滚")
		if ei := d.reloadConfig(core.ReasonCoreReplace); ei != nil {
			// Put the working core back instead of leaving an unusable one on disk.
			if serr := swapCoreKeepingBackup(d.p); serr != nil {
				d.log.Log("core", "error", "换回原核心失败: %v", serr)
			}
			if d.st.Desired.Running && !d.sup.Running() {
				rei := d.restoreRunningService("核心已换回原文件", ei.Cause, true)
				return &Response{OK: false, Revision: d.st.Revision, Output: "rollback=failed\n" + d.stateLines("rolled_back"), Error: rei}
			}
			return &Response{OK: false, Revision: d.st.Revision, Output: "rollback=failed\n" + d.stateLines("rolled_back"), Error: ei}
		}
		return &Response{OK: true, Revision: d.st.Revision, Output: "rollback=core\n" + d.stateLines("rolled_back")}
	}
	return &Response{OK: false, Error: &ErrorInfo{Stage: "cli", Cause: "rollback 只支持 config 或 core", Retryable: false}}
}

// parseScopeArg maps a CLI scope argument to a scope.
func parseScopeArg(arg string, entries []store.UIDEntry) (netrules.Scope, error) {
	switch arg {
	case "off":
		return netrules.Scope{Kind: netrules.ScopeOff}, nil
	case "all":
		return netrules.Scope{Kind: netrules.ScopeAll}, nil
	case "uid", "uid-list":
		// Rebuild from the persisted {package, uid, user} identity list: the
		// scope must always be derivable from entries that were validated
		// against the real package manager, never from bare numbers.
		uids, _ := normalizeUIDEntries(entries)
		if len(uids) == 0 {
			return netrules.Scope{}, errors.New("尚未保存受管应用列表，请先通过 WebUI 或 sb scope-apps 选择应用")
		}
		return netrules.NormalizeScope(netrules.Scope{Kind: netrules.ScopeUID, UIDs: uids}), nil
	case "exclude":
		// Same admission source as uid scope: only entries that were validated
		// against the real package manager can be excluded, never bare numbers.
		uids, _ := normalizeUIDEntries(entries)
		if len(uids) == 0 {
			return netrules.Scope{}, errors.New("尚未保存要排除的应用，请先通过 WebUI 或 sb scope-apps <BASE64URL_JSON> exclude 选择要排除的应用")
		}
		return excludeScope(uids), nil
	}
	return netrules.Scope{}, errors.New("scope 只接受 off|all|uid-list|exclude；指定应用请使用 sb scope-apps")
}

func (d *daemon) cmdScope(args []string) *Response {
	if len(args) != 1 {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "cli", Cause: "scope 需要且只接受一个参数", Retryable: false, Hint: "sb scope off|all|uid-list|exclude"}}
	}
	scope, err := parseScopeArg(args[0], d.st.UIDEntries)
	if err != nil {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "cli", Cause: err.Error(), Retryable: false}}
	}
	if scopeHasUIDList(scope.Kind) {
		if verr := validatePackages(d.st.UIDEntries); verr != nil {
			return &Response{OK: false, Error: packageErrorInfo(verr)}
		}
	}
	snap := snapshotState(d.st)
	switch scope.Kind {
	case netrules.ScopeOff:
		d.st.Desired.Scope = scopeOffName
		d.st.Desired.UIDs = nil
	case netrules.ScopeAll:
		d.st.Desired.Scope = scopeAllName
		d.st.Desired.UIDs = nil
	case netrules.ScopeExclude:
		d.st.Desired.Scope = scopeExcludeName
		d.st.Desired.UIDs = scope.UIDs
	default:
		d.st.Desired.Scope = scopeUIDName
		d.st.Desired.UIDs = scope.UIDs
	}
	// A user scope change is a confirmed relevant change: it reopens the budget.
	d.st.Retry.Network = store.RetryBudget{}
	if perr := persistState(d); perr != nil {
		if scope.Kind != netrules.ScopeOff {
			d.st = snap
			d.publish()
			return &Response{OK: false, Revision: d.st.Revision, Output: "scope=" + snap.Desired.Scope + "\n" + d.stateLines("unchanged"),
				Error: &ErrorInfo{Stage: "state.write", Cause: "保存接管范围失败: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限"}}
		}
		// Fail safe: the user asked to stop the takeover. Never restore a takeover
		// that was just stopped; withdraw it and report both facts separately.
		d.log.Log("net", "warn", "接管范围未能落盘，仍按用户要求撤销接管: %v", perr)
		rerr := d.removeNetwork()
		d.invalidateOps("接管范围已变化")
		out := "scope=off\n" + d.stateLines("changed")
		if rerr != nil {
			return &Response{OK: false, Revision: d.st.Revision, Output: out, Error: &ErrorInfo{Stage: "state.write",
				Cause: "保存接管范围失败且撤销接管失败: " + perr.Error() + " / " + d.errCause(rerr), Retryable: true, Hint: "检查 run 目录权限；执行 sb doctor"}}
		}
		return &Response{OK: false, Revision: d.st.Revision, Output: out, Error: &ErrorInfo{Stage: "state.write",
			Cause: "接管已撤销，但新的接管范围未能保存: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限；恢复后执行 sb stop 保存关闭状态"}}
	}
	d.invalidateOps("接管范围已变化")
	if d.st.Desired.Running && d.sup.Running() {
		// off, all and uid all go through Apply; Apply(off) == Remove and its
		// failure is propagated, never reported as success.
		if err := d.applyNetwork(true); err != nil {
			return &Response{OK: false, Revision: d.st.Revision, Output: "scope=" + d.st.Desired.Scope + "\n", Error: netErrInfo(err)}
		}
	} else if scope.Kind == netrules.ScopeOff {
		if err := d.removeNetwork(); err != nil {
			return &Response{OK: false, Revision: d.st.Revision, Output: "scope=" + d.st.Desired.Scope + "\n", Error: netErrInfo(err)}
		}
	}
	if scope.Kind == netrules.ScopeOff && d.st.Network.State != "down" {
		return &Response{OK: false, Revision: d.st.Revision, Output: "scope=" + d.st.Desired.Scope + "\n",
			Error: &ErrorInfo{Stage: "network", Cause: "期望关闭接管但网络状态为 " + d.st.Network.State, Retryable: true, Hint: "执行 sb doctor"}}
	}
	return &Response{OK: true, Revision: d.st.Revision, Output: "scope=" + d.st.Desired.Scope + "\n"}
}

// scopeAppsMode validates the optional mode argument of scope-apps.
func scopeAppsMode(args []string) (string, *ErrorInfo) {
	switch len(args) {
	case 1:
		return scopeUIDName, nil
	case 2:
		if args[1] != scopeUIDName && args[1] != scopeExcludeName {
			return "", &ErrorInfo{Stage: "cli", Cause: "scope-apps 的模式只接受 uid 或 exclude", Retryable: false, Hint: "sb scope-apps <BASE64URL_JSON> [uid|exclude]"}
		}
		return args[1], nil
	}
	return "", &ErrorInfo{Stage: "cli", Cause: "scope-apps 接受 <BASE64URL_JSON> [uid|exclude]", Retryable: false}
}

// applyScopeApps writes the validated application list into the state under the
// given mode. The list is the takeover target in uid mode and the exclusion
// list in exclude mode. An empty list never widens the takeover silently:
// uid → off, exclude → all.
func applyScopeApps(st *store.State, entries []store.UIDEntry, mode string) {
	uids, kept := normalizeUIDEntries(entries)
	if len(uids) == 0 {
		if mode == scopeExcludeName {
			st.Desired.Scope = scopeAllName
		} else {
			st.Desired.Scope = scopeOffName
		}
		st.Desired.UIDs = nil
		st.UIDEntries = nil
	} else {
		scope := excludeScope(uids)
		if mode != scopeExcludeName {
			scope = netrules.NormalizeScope(netrules.Scope{Kind: netrules.ScopeUID, UIDs: uids})
			st.Desired.Scope = scopeUIDName
		} else {
			st.Desired.Scope = scopeExcludeName
		}
		st.Desired.UIDs = scope.UIDs
		st.UIDEntries = kept
	}
	// A user scope change is a confirmed relevant change: it reopens the budget.
	st.Retry.Network = store.RetryBudget{}
}

// decodeScopeApps reads and admits the WebUI application list. It is shared by
// the daemon and the offline path so admission can never differ between them.
func decodeScopeApps(arg string) ([]store.UIDEntry, *ErrorInfo) {
	raw, err := decodeArg(arg)
	if err != nil {
		return nil, &ErrorInfo{Stage: "cli", Cause: err.Error(), Retryable: false}
	}
	if len(raw) > 512*1024 {
		return nil, &ErrorInfo{Stage: "cli", Cause: "应用列表过大", Retryable: false}
	}
	var entries []store.UIDEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, &ErrorInfo{Stage: "cli", Cause: "scope-apps 参数必须是 [{package,uid,user}]", Retryable: false}
	}
	if err := validatePackages(entries); err != nil {
		return nil, packageErrorInfo(err)
	}
	return entries, nil
}

// cmdScopeApps stores the managed (uid) or excluded (exclude) application list
// passed by the WebUI.
func (d *daemon) cmdScopeApps(args []string) *Response {
	mode, ei := scopeAppsMode(args)
	if ei != nil {
		return &Response{OK: false, Error: ei}
	}
	entries, ei := decodeScopeApps(args[0])
	if ei != nil {
		return &Response{OK: false, Error: ei}
	}
	snap := snapshotState(d.st)
	applyScopeApps(&d.st, entries, mode)
	if perr := persistState(d); perr != nil {
		d.st = snap
		d.publish()
		return &Response{OK: false, Revision: d.st.Revision, Output: fmt.Sprintf("scope=%s\napps=%d\n", d.st.Desired.Scope, len(d.st.UIDEntries)) + d.stateLines("unchanged"),
			Error: &ErrorInfo{Stage: "state.write", Cause: "保存应用范围失败: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限"}}
	}
	d.invalidateOps("应用范围已变化")
	if d.st.Desired.Running && d.sup.Running() {
		if err := d.applyNetwork(true); err != nil {
			return &Response{OK: false, Revision: d.st.Revision, Output: fmt.Sprintf("scope=%s\napps=%d\n", d.st.Desired.Scope, len(d.st.UIDEntries)), Error: netErrInfo(err)}
		}
	}
	return &Response{OK: true, Revision: d.st.Revision, Output: fmt.Sprintf("scope=%s\napps=%d\nuids=%s\n", d.st.Desired.Scope, len(d.st.UIDEntries), joinInts(d.st.Desired.UIDs))}
}

// cmdTether persists the hotspot / USB-sharing switch and, while the service is
// running, re-applies the takeover so the tether rules follow the intent. A
// failed state write rolls the in-memory setting back, like every other toggle.
func (d *daemon) cmdTether(args []string) *Response {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "cli", Cause: "tether 只接受 on 或 off", Retryable: false}}
	}
	on := args[0] == "on"
	if d.st.Desired.Tether == on {
		return &Response{OK: true, Revision: d.st.Revision, Output: tetherLine(on) + "unchanged=true\n"}
	}
	snap := snapshotState(d.st)
	d.st.Desired.Tether = on
	if perr := persistState(d); perr != nil {
		d.st = snap
		d.publish()
		return &Response{OK: false, Revision: d.st.Revision, Output: "tether=failed\n" + d.stateLines("unchanged"),
			Error: &ErrorInfo{Stage: "state.write", Cause: "保存热点 / USB 共享开关失败: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限"}}
	}
	// The data plane reads its options once, at construction: a real manager is
	// rebuilt so the new switch is part of the next commit. Nothing is torn down
	// here - Apply below reconciles the lease against the new parameters.
	if _, real := d.nr.(*netrules.Manager); real {
		d.nr = d.netManager()
	}
	if d.st.Desired.Running && d.sup.Running() {
		if err := d.applyNetwork(true); err != nil {
			return &Response{OK: false, Revision: d.st.Revision, Output: tetherLine(on) + "applied=false\n" + d.stateLines("changed"), Error: netErrInfo(err)}
		}
		return &Response{OK: true, Revision: d.st.Revision, Output: tetherLine(on) + "applied=true\n" + fmt.Sprintf("scope=%s\nnetwork=%s\n", d.st.Desired.Scope, d.st.Network.State)}
	}
	return &Response{OK: true, Revision: d.st.Revision, Output: tetherLine(on) + "note=服务未运行，开关已保存，启动后生效\n"}
}

// normalizeUIDEntries keeps the valid managed applications and their unique uids.
func normalizeUIDEntries(entries []store.UIDEntry) ([]int, []store.UIDEntry) {
	var uids []int
	var kept []store.UIDEntry
	seen := map[int]bool{}
	for _, e := range entries {
		if e.UID <= 0 || e.Package == "" {
			continue
		}
		kept = append(kept, e)
		if !seen[e.UID] {
			seen[e.UID] = true
			uids = append(uids, e.UID)
		}
	}
	return uids, kept
}

func (d *daemon) cmdToggle(args []string, what string) *Response {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "cli", Cause: what + " 只接受 on 或 off", Retryable: false}}
	}
	on := args[0] == "on"
	snap := snapshotState(d.st)
	prevNext := d.nextUpdateAt
	switch what {
	case "autostart":
		d.st.Desired.Autostart = on
	case "auto-update":
		d.st.Desired.AutoUpdate = on
		if on && d.st.Desired.Running {
			d.armUpdate()
		}
		if !on {
			d.nextUpdateAt = time.Time{}
		}
	case "panel":
		// The panel switch changes the derived run config. cmdPanel validates the
		// candidate derived config first, restarts only when something really
		// changed, propagates every failure and restores the previous setting and
		// service; the reply carries the actual state.
		return d.cmdPanel(on)
	}
	if perr := persistState(d); perr != nil {
		d.st = snap
		d.nextUpdateAt = prevNext
		d.publish()
		return &Response{OK: false, Revision: d.st.Revision, Output: fmt.Sprintf("%s=failed\n", what) + d.stateLines("unchanged"),
			Error: &ErrorInfo{Stage: "state.write", Cause: "保存设置失败: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限"}}
	}
	return &Response{OK: true, Revision: d.st.Revision, Output: fmt.Sprintf("%s=%t\n", what, on)}
}

func (d *daemon) cmdPanelSecret() *Response {
	secret, err := config.PanelSecret(d.p)
	if err != nil {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "panel", Cause: err.Error(), Retryable: false, Hint: "检查 config/panel.key 权限"}}
	}
	d.log.AddSecret(secret)
	// The secret is only returned to the local root client; it is never logged.
	return &Response{OK: true, Output: "panel_secret=" + secret + "\n"}
}

func (d *daemon) cmdUIScale(args []string) *Response {
	if len(args) == 0 || args[0] == "get" {
		return &Response{OK: true, Output: fmt.Sprintf("ui_scale=%d\n", d.st.Desired.UIScale)}
	}
	if args[0] != "set" || len(args) != 2 {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "cli", Cause: "ui-scale 用法为 get 或 set <80..120>", Retryable: false}}
	}
	v, err := strconv.Atoi(args[1])
	if err != nil || v < 80 || v > 120 {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "cli", Cause: "ui-scale 取值必须在 80..120", Retryable: false}}
	}
	snap := snapshotState(d.st)
	d.st.Desired.UIScale = v
	if perr := persistState(d); perr != nil {
		d.st = snap
		d.publish()
		return &Response{OK: false, Revision: d.st.Revision, Output: "ui_scale=failed\n" + d.stateLines("unchanged"),
			Error: &ErrorInfo{Stage: "state.write", Cause: "保存界面缩放失败: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限"}}
	}
	return &Response{OK: true, Revision: d.st.Revision, Output: fmt.Sprintf("ui_scale=%d\n", v)}
}

// cmdAutoUpdateInterval reads or sets the auto-update interval in minutes.
// When the service is running with auto-update on, a new interval is armed from
// now so a shorter interval takes effect immediately.
func (d *daemon) cmdAutoUpdateInterval(args []string) *Response {
	if len(args) == 0 || args[0] == "get" {
		return &Response{OK: true, Output: fmt.Sprintf("auto_update_interval=%d\n", d.st.Desired.AutoUpdateInterval)}
	}
	if args[0] != "set" || len(args) != 2 {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "cli", Cause: "auto-update-interval 用法为 get 或 set <15..43200>", Retryable: false}}
	}
	v, err := strconv.Atoi(args[1])
	if err != nil || v < store.MinAutoUpdateInterval || v > store.MaxAutoUpdateInterval {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "cli", Cause: "auto-update-interval 取值必须在 15..43200（分钟）", Retryable: false}}
	}
	prevInterval := d.st.Desired.AutoUpdateInterval
	prevNext := d.nextUpdateAt
	d.st.Desired.AutoUpdateInterval = v
	if d.st.Desired.AutoUpdate && d.st.Desired.Running {
		d.rearmUpdate()
	}
	if perr := persistState(d); perr != nil {
		// The reply says "unchanged": make the in-memory state and the timer say
		// the same thing as the disk instead of leaving a half-applied change.
		d.st.Desired.AutoUpdateInterval = prevInterval
		d.nextUpdateAt = prevNext
		return &Response{OK: false, Revision: d.st.Revision, Output: "auto_update_interval=failed\n" + d.stateLines("unchanged"),
			Error: &ErrorInfo{Stage: "state.write", Cause: "保存设置失败: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限"}}
	}
	return &Response{OK: true, Revision: d.st.Revision, Output: fmt.Sprintf("auto_update_interval=%d\n", v)}
}
