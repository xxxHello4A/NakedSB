// Offline execution paths: everything that must work while the daemon is not
// running. Read-only commands are served locally; the "first use" write verbs
// (save-url, update, autostart, auto-update, panel, ui-scale, scope,
// scope-apps) are executed directly under the same single-writer lock the
// daemon holds, so state.json and config.json can never be corrupted by a
// concurrent writer - and nothing here ever starts the core, installs the
// takeover or spawns a daemon.
package main

import (
	"context"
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

// offlineWrites are the verbs allowed to run without a daemon. start/restart may
// spawn the daemon (handled in main.go); stop, recover and rollback act on a
// live service and therefore require one.
var offlineWrites = map[string]bool{
	"save-url": true, "update": true, "autostart": true, "auto-update": true,
	"auto-update-interval": true, "mode": true,
	"panel": true, "ui-scale": true, "scope": true, "scope-apps": true,
	"tether": true, "core-install": true,
}

// readOnlyLocal are the verbs that only read state and the filesystem.
var readOnlyLocal = map[string]bool{
	"status": true, "doctor": true, "logs": true, "core-check": true,
	"core-info": true, "config-check": true, "config-info": true,
	"probe": true, "core-list": true,
}

// downloadConfig is the downloader of the offline update path (tests replace it).
var downloadConfig = config.Download

// newNetManager builds the read-only netrules manager (the local path only uses
// Probe and Status, which never write).
func newNetManager(p config.Paths) *netrules.Manager {
	st, _ := store.Load(p.State)
	return netrules.New(netrules.Options{
		Hybrid: st.Desired.Mode == "hybrid", Tether: st.Desired.Tether,
		Exec:      netrules.NewRealExecutor(nil),
		LeasePath: p.Lease,
		ProcRoot:  p.ProcDir,
		CorePID:   func() int { return 0 },
	})
}

// localCoreRunning verifies the recorded core process by pid, executable path
// and start time (diagnostics only, never polling).
func localCoreRunning(p config.Paths, st store.State) (bool, int) {
	if st.Core.PID <= 0 {
		return false, 0
	}
	if ok, _ := coreProcessIdentity(p, st.Core.PID, st.Core.StartTicks); !ok {
		return false, 0
	}
	return true, st.Core.PID
}

// runLocal serves every verb that does not need the daemon.
func runLocal(p config.Paths, verb string, args []string, wantJSON bool) int {
	switch verb {
	case "status":
		return localStatus(p, wantJSON)
	case "doctor":
		return localDoctor(p, wantJSON)
	case "logs":
		return localLogs(p, args)
	case "core-check":
		return printLocal("core-check", coreCheckResponse(readEnv{p: p}), false)
	case "core-info":
		st, _ := store.Load(p.State)
		_, pid := localCoreRunning(p, st)
		return printLocal("core-info", coreInfoResponse(readEnv{p: p}, readSnapshot{st: st, corePID: pid}, wantJSON), wantJSON)
	case "config-check":
		st, _ := store.Load(p.State)
		return printLocal("config-check", configCheckResponse(p, st), false)
	case "config-info":
		st, _ := store.Load(p.State)
		return printLocal("config-info", configInfoResponse(p, st, wantJSON), wantJSON)
	case "probe":
		return printLocal("probe", probeResponse(p, wantJSON), wantJSON)
	case "core-list":
		return printLocal("core-list", coreListResponse(p, wantJSON), wantJSON)
	}
	if offlineWrites[verb] {
		return runOfflineWrite(p, verb, args, wantJSON)
	}
	return fail(verb, &ErrorInfo{Stage: "client", Cause: "该命令需要运行中的管理器", Retryable: true, Hint: "执行 sb start"})
}

// printLocal renders a locally produced response exactly like the daemon's.
func printLocal(verb string, resp *Response, wantJSON bool) int {
	if resp.Error != nil {
		return fail(verb, resp.Error)
	}
	if wantJSON && len(resp.JSON) > 0 {
		os.Stdout.Write(resp.JSON)
		return 0
	}
	if resp.Output != "" {
		if !strings.HasSuffix(resp.Output, "\n") {
			resp.Output += "\n"
		}
		fmt.Print(resp.Output)
		return 0
	}
	if len(resp.JSON) > 0 {
		os.Stdout.Write(resp.JSON)
	}
	return 0
}

func localStatus(p config.Paths, wantJSON bool) int {
	st, err := store.Load(p.State)
	if err != nil {
		st = store.Default()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ns, nerr := newNetManager(p).Status(ctx)
	if nerr != nil {
		ns = nil
	}
	running, pid := localCoreRunning(p, st)
	st.Monitors = store.Monitors{Netlink: "failed", Inotify: "failed"}
	doc := describe(p, st, running, pid, ns)
	if err != nil {
		doc.Health = "unknown"
		doc.Error = &ErrorInfo{Stage: "state.read", Cause: "状态校验失败，未覆盖原记录"}
	} else if running || st.Desired.Running {
		doc.Health = "degraded"
		doc.Error = &ErrorInfo{Stage: "supervisor", Cause: "管理器未运行，监管缺失", Hint: "先核对遗留进程，再停止或启动服务"}
	}
	if doc.Error == nil && !running && st.Desired.Running {
		doc.Error = &ErrorInfo{Stage: "client", Cause: "管理器未运行，实际状态来自本机核对", Retryable: true, Hint: "执行 sb start"}
		if doc.Health == "unknown" {
			doc.Health = "degraded"
		}
	}
	if wantJSON {
		data, _ := marshalJSON(doc)
		os.Stdout.Write(data)
		return 0
	}
	fmt.Print(statusText(doc))
	return 0
}

func localDoctor(p config.Paths, wantJSON bool) int {
	st, err := store.Load(p.State)
	if err != nil {
		st = store.Default()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st.Monitors = store.Monitors{Netlink: "failed", Inotify: "failed"}
	rep := buildDoctor(ctx, p, st, false, newNetManager(p))
	if wantJSON {
		data, _ := marshalJSON(rep)
		os.Stdout.Write(data)
	} else {
		fmt.Print(doctorText(rep))
	}
	if rep.Ready {
		return 0
	}
	return 1
}

func localLogs(p config.Paths, args []string) int {
	category, level, tail, ei := parseLogArgs(args)
	if ei != nil {
		return fail("logs", ei)
	}
	lines, err := NewLogger(p.LogsDir).Tail(category, level, tail)
	if err != nil {
		return fail("logs", &ErrorInfo{Stage: "logs", Cause: err.Error(), Retryable: true})
	}
	if len(lines) > 0 {
		fmt.Println(strings.Join(lines, "\n"))
	}
	return 0
}

// ------------------------------------------------------------------ offline writes

// lockError is the error reported when the write lock cannot be taken: another
// writer (the daemon or a concurrent client) holds manager.lock.
func lockError(p config.Paths, verb string, err error) int {
	return fail(verb, &ErrorInfo{
		Stage: "state.lock", Cause: "无法获取写锁: " + err.Error(), Retryable: true,
		Hint: "管理器或另一个命令正在写入（" + p.Lock + "）；稍后重试",
	})
}

func runOfflineWrite(p config.Paths, verb string, args []string, wantJSON bool) int {
	if err := p.EnsureDirs(); err != nil {
		return fail(verb, &ErrorInfo{Stage: "config.write", Cause: err.Error(), Retryable: true, Hint: "检查数据目录权限"})
	}
	switch verb {
	case "mode":
		return printLocal(verb, offlineMode(p, args), false)
	case "save-url":
		return offlineSaveURL(p, args)
	case "update":
		return offlineUpdate(p, wantJSON)
	case "autostart", "auto-update", "panel":
		return offlineToggle(p, verb, args)
	case "ui-scale":
		return offlineUIScale(p, args)
	case "auto-update-interval":
		return offlineAutoUpdateInterval(p, args)
	case "scope":
		return offlineScope(p, args)
	case "scope-apps":
		return offlineScopeApps(p, args)
	case "tether":
		return offlineTether(p, args)
	case "core-install":
		return offlineCoreInstall(p, args)
	}
	return fail(verb, &ErrorInfo{Stage: "client", Cause: "该命令需要运行中的管理器", Retryable: true, Hint: "执行 sb start"})
}

// updateState runs fn against the state document under the single-writer lock.
func updateState(p config.Paths, fn func(st *store.State) error) (store.State, error) {
	return store.Update(p.Lock, p.State, fn)
}

func offlineSaveURL(p config.Paths, args []string) int {
	if len(args) != 1 {
		return fail("save-url", &ErrorInfo{Stage: "cli", Cause: "save-url 需要且只接受一个 BASE64URL 参数", Retryable: false})
	}
	raw, err := decodeArg(args[0])
	if err != nil {
		return fail("save-url", &ErrorInfo{Stage: "cli", Cause: err.Error(), Retryable: false, Hint: "WebUI 需传入 base64url 编码的 HTTPS 链接"})
	}
	link := strings.TrimSpace(string(raw))
	if !config.ValidURL(link) {
		return fail("save-url", &ErrorInfo{Stage: "config.save", Cause: "仅接受 HTTPS 完整配置链接，不能带账号、密码或片段", Retryable: false})
	}
	prev := config.Remote(p)
	wrote := false
	version := int64(0)
	_, uerr := updateState(p, func(st *store.State) error {
		// The previous link is read again under the lock: the value captured
		// before the lock may already be obsolete.
		cur := config.Remote(p)
		prev = cur
		if err := config.SaveRemote(p, link); err != nil {
			return err
		}
		wrote = true
		st.Config.SourceSaved = true
		if link != cur {
			// A different link is a new source. The version only moves forward,
			// so a download that started against the previous link stays invalid
			// even when the old link is saved again later (A→B→A).
			st.Config.SourceVersion++
		}
		version = st.Config.SourceVersion
		return nil
	})
	if uerr != nil {
		if wrote {
			// The link file was replaced but the state could not be committed:
			// put the previous link back so a failed save-url changes nothing.
			if rerr := restoreRemoteSource(p, prev); rerr != nil {
				return fail("save-url", &ErrorInfo{Stage: "state.write",
					Cause: "保存状态失败且恢复原链接失败: " + uerr.Error() + " / " + rerr.Error(), Retryable: false, Hint: "重新执行 sb save-url"})
			}
			return fail("save-url", &ErrorInfo{Stage: "state.write",
				Cause: "保存状态失败，已恢复原远程链接: " + uerr.Error(), Retryable: true, Hint: "检查 run 目录权限后重试"})
		}
		return lockError(p, "save-url", uerr)
	}
	NewLogger(p.LogsDir).Log("service", "info", "已保存远程配置链接 host=%s source.version=%d（离线，管理器未运行）", config.RedactURL(link), version)
	fmt.Printf("save_url=ok\ndaemon=not_running\nhost=%s\n%s", config.RedactURL(link), sourceVersionLine(version))
	return 0
}

func offlineToggle(p config.Paths, verb string, args []string) int {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		return fail(verb, &ErrorInfo{Stage: "cli", Cause: verb + " 只接受 on 或 off", Retryable: false})
	}
	on := args[0] == "on"
	_, err := updateState(p, func(st *store.State) error {
		switch verb {
		case "autostart":
			st.Desired.Autostart = on
		case "auto-update":
			st.Desired.AutoUpdate = on
		case "panel":
			st.Desired.Panel = on
		}
		return nil
	})
	if err != nil {
		return lockError(p, verb, err)
	}
	fmt.Printf("%s=%t\ndaemon=not_running\n", verb, on)
	return 0
}

func offlineUIScale(p config.Paths, args []string) int {
	if len(args) == 0 || args[0] == "get" {
		st, err := store.Load(p.State)
		if err != nil {
			st = store.Default()
		}
		fmt.Printf("ui_scale=%d\n", st.Desired.UIScale)
		return 0
	}
	if args[0] != "set" || len(args) != 2 {
		return fail("ui-scale", &ErrorInfo{Stage: "cli", Cause: "ui-scale 用法为 get 或 set <80..120>", Retryable: false})
	}
	v, err := strconv.Atoi(args[1])
	if err != nil || v < 80 || v > 120 {
		return fail("ui-scale", &ErrorInfo{Stage: "cli", Cause: "ui-scale 取值必须在 80..120", Retryable: false})
	}
	if _, uerr := updateState(p, func(st *store.State) error {
		st.Desired.UIScale = v
		return nil
	}); uerr != nil {
		return lockError(p, "ui-scale", uerr)
	}
	fmt.Printf("ui_scale=%d\ndaemon=not_running\n", v)
	return 0
}

// offlineAutoUpdateInterval reads or saves the auto-update interval (minutes)
// without a daemon, under the same single-writer state lock as every offline
// write. It never starts the core or installs a takeover.
func offlineAutoUpdateInterval(p config.Paths, args []string) int {
	if len(args) == 0 || args[0] == "get" {
		st, err := store.Load(p.State)
		if err != nil {
			st = store.Default()
		}
		fmt.Printf("auto_update_interval=%d\n", st.Desired.AutoUpdateInterval)
		return 0
	}
	if args[0] != "set" || len(args) != 2 {
		return fail("auto-update-interval", &ErrorInfo{Stage: "cli", Cause: "auto-update-interval 用法为 get 或 set <15..43200>", Retryable: false})
	}
	v, err := strconv.Atoi(args[1])
	if err != nil || v < store.MinAutoUpdateInterval || v > store.MaxAutoUpdateInterval {
		return fail("auto-update-interval", &ErrorInfo{Stage: "cli", Cause: "auto-update-interval 取值必须在 15..43200（分钟）", Retryable: false})
	}
	if _, uerr := updateState(p, func(st *store.State) error {
		st.Desired.AutoUpdateInterval = v
		return nil
	}); uerr != nil {
		return lockError(p, "auto-update-interval", uerr)
	}
	fmt.Printf("auto_update_interval=%d\ndaemon=not_running\n", v)
	return 0
}

func offlineScope(p config.Paths, args []string) int {
	if len(args) != 1 {
		return fail("scope", &ErrorInfo{Stage: "cli", Cause: "scope 需要且只接受一个参数", Retryable: false, Hint: "sb scope off|all|uid-list|exclude"})
	}
	var scope netrules.Scope
	var berr *ErrorInfo
	_, err := updateState(p, func(st *store.State) error {
		s, perr := parseScopeArg(args[0], st.UIDEntries)
		if perr != nil {
			berr = &ErrorInfo{Stage: "cli", Cause: perr.Error(), Retryable: false}
			return perr
		}
		if scopeHasUIDList(s.Kind) {
			if verr := validatePackages(st.UIDEntries); verr != nil {
				berr = packageErrorInfo(verr)
				return verr
			}
		}
		scope = s
		switch s.Kind {
		case netrules.ScopeOff:
			st.Desired.Scope = scopeOffName
			st.Desired.UIDs = nil
		case netrules.ScopeAll:
			st.Desired.Scope = scopeAllName
			st.Desired.UIDs = nil
		case netrules.ScopeExclude:
			st.Desired.Scope = scopeExcludeName
			st.Desired.UIDs = s.UIDs
		default:
			st.Desired.Scope = scopeUIDName
			st.Desired.UIDs = s.UIDs
		}
		st.Retry.Network = store.RetryBudget{}
		return nil
	})
	if berr != nil {
		return fail("scope", berr)
	}
	if err != nil {
		return lockError(p, "scope", err)
	}
	// Without a daemon the intent is only stored: no rule is written here.
	fmt.Printf("scope=%s\ndaemon=not_running\nnote=期望范围已保存，执行 sb start 后生效\n", scopeKindName(scope.Kind))
	return 0
}

// offlineScopeApps stores the validated application list under the requested
// mode without a daemon. Same admission, same state shape and the same
// single-writer lock as the online path; nothing is applied.
func offlineScopeApps(p config.Paths, args []string) int {
	mode, ei := scopeAppsMode(args)
	if ei != nil {
		return fail("scope-apps", ei)
	}
	entries, ei := decodeScopeApps(args[0])
	if ei != nil {
		return fail("scope-apps", ei)
	}
	st, uerr := updateState(p, func(st *store.State) error {
		applyScopeApps(st, entries, mode)
		return nil
	})
	if uerr != nil {
		return lockError(p, "scope-apps", uerr)
	}
	fmt.Printf("scope=%s\napps=%d\nuids=%s\ndaemon=not_running\n", st.Desired.Scope, len(st.UIDEntries), joinInts(st.Desired.UIDs))
	return 0
}

// offlineTether persists the hotspot / USB-sharing switch without a daemon. It
// never installs rules: the switch takes effect when the service next starts.
func offlineTether(p config.Paths, args []string) int {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		return fail("tether", &ErrorInfo{Stage: "cli", Cause: "tether 只接受 on 或 off", Retryable: false})
	}
	on := args[0] == "on"
	if _, err := updateState(p, func(st *store.State) error {
		st.Desired.Tether = on
		return nil
	}); err != nil {
		return lockError(p, "tether", err)
	}
	fmt.Print(tetherLine(on) + "daemon=not_running\nnote=期望开关已保存，执行 sb start 后生效\n")
	return 0
}

// offlineUpdate downloads, validates and switches the configuration without a
// daemon. Everything that touches shared files (derived panel key, derived
// candidate, core check, config.json.new, backup, switch, state) happens inside
// the single-writer lock, so two concurrent offline commands can never step on
// each other. It refuses to touch the configuration while a core is running or a
// takeover lease exists, and only an explicitly missing core skips the check.
func offlineUpdate(p config.Paths, wantJSON bool) int {
	base, lerr := store.Load(p.State)
	if lerr != nil {
		return fail("update", &ErrorInfo{Stage: "state.read", Cause: "状态文件无法读取，未开始更新: " + lerr.Error(), Retryable: true, Hint: "检查 run 目录权限与 state.json"})
	}
	link := config.Remote(p)
	if link == "" {
		return fail("update", &ErrorInfo{Stage: "config.download", Cause: "尚未保存远程链接", Retryable: false, Hint: "执行 sb save-url <BASE64URL>"})
	}
	// Start snapshot: the source version, the configuration generation and the
	// link this download belongs to. The link is read and downloaded outside the
	// lock, so all three have to be checked again once the lock is held.
	source := newSourceTicket(base, link)
	log := NewLogger(p.LogsDir)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	body, derr := downloadConfig(ctx, link, config.MaxBytes)
	if derr != nil {
		return fail("update", &ErrorInfo{Stage: "config.download", Cause: derr.Error(), Retryable: true, Hint: "检查链接与网络后重试"})
	}
	if _, perr := config.Parse(body); perr != nil {
		return fail("update", &ErrorInfo{Stage: "config.validate", Cause: perr.Error(), Retryable: false, Hint: "链接内容不符合 NakedSB 配置结构"})
	}

	var out string
	var berr *ErrorInfo
	uerr := store.WithLock(p.Lock, func() error {
		st, lerr := store.Load(p.State)
		if lerr != nil {
			return lerr
		}
		// Re-check under the lock, before anything is written: a save-url,
		// another update or a rollback that ran while this download was in
		// flight makes the result stale. A stale result writes nothing at all -
		// no configuration, no backup, no error record and no timestamp.
		if reason := staleSourceReason(source, st, config.Remote(p)); reason != "" {
			berr = &ErrorInfo{Stage: "config.source", Cause: "离线更新已作废：" + reason, Retryable: true, Hint: "重新执行 sb update"}
			return fmt.Errorf("stale source")
		}
		failWith := func(cause string) error {
			st.Config.LastError = &cause
			if _, serr := store.Save(p.State, st); serr != nil {
				return serr
			}
			return fmt.Errorf("%s", cause)
		}
		// A running core or an installed takeover must never be switched behind
		// their back: the lease is kept and the old rules may still be in force.
		if running, pid := localCoreRunning(p, st); running {
			berr = &ErrorInfo{Stage: "config.update", Cause: fmt.Sprintf("核心仍在运行 pid=%d，离线更新不会替换正在使用的配置", pid),
				Retryable: true, Hint: "执行 sb stop 后再执行 sb update"}
			return fmt.Errorf("core running")
		}
		if _, serr := os.Stat(p.Lease); serr == nil {
			berr = &ErrorInfo{Stage: "config.update", Cause: "仍存在接管租约，旧规则可能仍在生效",
				Retryable: true, Hint: "执行 sb recover 或 sb stop 撤销接管后再更新"}
			return fmt.Errorf("lease present")
		}
		if old, rerr := os.ReadFile(p.Config); rerr == nil && string(old) == string(body) {
			_ = os.Remove(p.ConfigNew)
			st.Config.SourceSaved = true
			st.Config.LastError = nil
			if _, serr := store.Save(p.State, st); serr != nil {
				return serr
			}
			out = fmt.Sprintf("update=unchanged\ndaemon=not_running\ncore=not_restarted\nconfig.generation=%d\n", st.Config.Generation)
			return nil
		}
		// Derive the candidate for the stored panel setting and let the real core
		// check decide - inside the lock, before config.json is replaced. Only an
		// explicitly missing core skips the check; any other problem is a refusal.
		cand, cerr := prepareDerived(p, body, st.Desired.Panel, st.Desired.Mode == "hybrid")
		if cerr != nil {
			ce := core.AsCheckError(cerr)
			return failWith("无法生成运行配置: " + ce.Cause)
		}
		defer cand.cleanup()
		coreCheck := "skipped(no core)"
		_, serr := os.Stat(p.Core)
		switch {
		case os.IsNotExist(serr):
			// first use: the core has not been placed yet
		case serr != nil:
			ce := core.AsCheckError(&core.CheckError{Stage: "core.check", Cause: "无法访问核心文件: " + serr.Error(), Retryable: true, Hint: "检查核心路径权限"})
			return failWith(ce.Cause)
		default:
			if _, ierr := core.Inspect(p.Core); ierr != nil {
				ce := core.AsCheckError(ierr)
				return failWith("核心校验失败: " + ce.Cause)
			}
			if _, xerr := core.Check(p.Core, core.Options{DataRoot: p.DataRoot, Config: cand.path}); xerr != nil {
				ce := core.AsCheckError(xerr)
				log.Log("service", "warn", "候选配置被拒绝: %s", core.CheckFailureLog(ce.ExitCode, ce.Line))
				berr = &ErrorInfo{Stage: "core.check", Cause: ce.Cause, Retryable: false, Hint: "旧配置未更改；检查配置字段"}
				return fmt.Errorf("%s", ce.Cause)
			}
			coreCheck = "ok"
		}
		if werr := store.WriteFileAtomic(p.ConfigNew, body, 0o600); werr != nil {
			return failWith("写入候选配置失败: " + werr.Error())
		}
		if berr := backupConfigAt(p); berr != nil {
			_ = os.Remove(p.ConfigNew)
			return failWith("备份旧配置失败: " + berr.Error())
		}
		if rerr := os.Rename(p.ConfigNew, p.Config); rerr != nil {
			return failWith("替换配置失败: " + rerr.Error())
		}
		if eerr := rebuildEffectiveAt(p, st.Desired.Panel, log, st.Desired.Mode == "hybrid"); eerr != nil {
			_ = rollbackConfigAt(p, st.Desired.Panel, log, st.Desired.Mode == "hybrid")
			return failWith("生成运行配置失败: " + eerr.Error())
		}
		st.Config.Generation++
		st.Config.UpdatedAt = time.Now().Unix()
		st.Config.SourceSaved = true
		st.Config.LastError = nil
		if _, serr := store.Save(p.State, st); serr != nil {
			return serr
		}
		out = fmt.Sprintf("update=ok\ndaemon=not_running\ncore=not_restarted\nconfig.generation=%d\nconfig.core_check=%s\n", st.Config.Generation, coreCheck)
		return nil
	})
	if berr != nil {
		log.Log("service", "warn", "离线更新被拒绝: %s", berr.Cause)
		return fail("update", berr)
	}
	if uerr != nil {
		log.Log("service", "warn", "离线更新失败: %v", uerr)
		return fail("update", &ErrorInfo{Stage: "config.update", Cause: uerr.Error(), Retryable: true, Hint: "检查 config 目录权限与 state.json 后重试"})
	}
	log.Log("service", "info", "离线更新完成（管理器未运行，核心未重启）")
	fmt.Print(out)
	return 0
}
