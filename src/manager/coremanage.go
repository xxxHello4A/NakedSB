// Local core management: listing the two fixed download directories
// (`sb core-list`) and installing one of their files as the managed core
// (`sb core-install`). Everything is on-demand, bounded and reported honestly:
// a validated candidate is backed up, atomically installed with mode 0755 and -
// only when the service is really running - reloaded through the existing
// core-replace flow, which puts the previous core and the previous service back
// when the new one does not come up.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/store"
)

// coreDirs are the fixed candidate directories, in scan order. The index into
// this list is the `<dirIndex>` of `sb core-install <dirIndex>/<name>`.
var coreDirs = []string{"/sdcard/Download", "/data/local/tmp"}

// offlineCoreRun is the runner the offline install path uses to probe
// `version` on a candidate (tests replace it; nil means real exec).
var offlineCoreRun core.Runner

// coreScanDirs returns the candidate directories for one installation. A test
// root prefixes them so no test can ever read a real device directory.
func coreScanDirs(p config.Paths) []string {
	if p.TestRoot == "" {
		return append([]string(nil), coreDirs...)
	}
	out := make([]string, 0, len(coreDirs))
	for _, d := range coreDirs {
		out = append(out, p.TestRoot+d)
	}
	return out
}

// coreListText renders the candidate list as key=value lines.
func coreListText(list core.List) string {
	var b strings.Builder
	fmt.Fprintf(&b, "dirs=%s\n", strings.Join(list.Dirs, ","))
	fmt.Fprintf(&b, "candidates=%d\n", len(list.Items))
	for i, it := range list.Items {
		fmt.Fprintf(&b, "candidate.%d.dir=%s\n", i, it.Dir)
		fmt.Fprintf(&b, "candidate.%d.name=%s\n", i, it.Name)
		fmt.Fprintf(&b, "candidate.%d.size=%d\n", i, it.Size)
		fmt.Fprintf(&b, "candidate.%d.mtime=%d\n", i, it.MTime)
		fmt.Fprintf(&b, "candidate.%d.kind=%s\n", i, it.Kind)
	}
	if len(list.Skipped) > 0 {
		fmt.Fprintf(&b, "skipped=%d\n", len(list.Skipped))
		for i, sk := range list.Skipped {
			fmt.Fprintf(&b, "skipped.%d.dir=%s\n", i, sk.Dir)
			fmt.Fprintf(&b, "skipped.%d.name=%s\n", i, sk.Name)
			fmt.Fprintf(&b, "skipped.%d.reason=%s\n", i, sk.Reason)
		}
	}
	return b.String()
}

// coreListResponse serves `sb core-list`.
func coreListResponse(p config.Paths, wantJSON bool) *Response {
	list := core.ScanCandidates(coreScanDirs(p))
	js, err := marshalJSON(list)
	if err != nil {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "core.list", Cause: "候选列表无法序列化", Retryable: false}}
	}
	out := coreListText(list)
	if wantJSON {
		return &Response{OK: true, JSON: js, Output: out}
	}
	return &Response{OK: true, Output: out, JSON: js}
}

// installErrInfo maps a core install failure onto the CLI error contract.
func installErrInfo(err error) *ErrorInfo {
	ce := core.AsCheckError(err)
	return &ErrorInfo{Stage: ce.Stage, Cause: ce.Cause, Retryable: ce.Retryable, Hint: ce.Hint}
}

// coreInstallArgs validates the core-install argument shape.
func coreInstallArgs(args []string) (name, expectSHA string, ei *ErrorInfo) {
	if len(args) < 1 || len(args) > 2 {
		return "", "", &ErrorInfo{Stage: "cli", Cause: "core-install 用法为 core-install <文件名> [sha256]", Retryable: false, Hint: "执行 sb core-list 查看可选文件"}
	}
	if len(args) == 2 {
		v, err := core.NormalizeSHA256(args[1])
		if err != nil {
			return "", "", installErrInfo(err)
		}
		expectSHA = v
	}
	return args[0], expectSHA, nil
}

// coreInstallOutcome reports what one install did, so the CLI text and the
// error contract never disagree.
type coreInstallOutcome struct {
	Source      string
	SourceSHA   string
	CoreSHA     string
	PreviousSHA string
	Version     string
	Backup      string // ok | none
	Unchanged   bool
}

// lines renders the install facts as key=value lines.
func (o coreInstallOutcome) lines() string {
	var b strings.Builder
	if o.Unchanged {
		b.WriteString("unchanged=true\n")
	}
	if o.PreviousSHA != "" {
		fmt.Fprintf(&b, "previous.sha256=%s\n", o.PreviousSHA)
	}
	fmt.Fprintf(&b, "source=%s\n", o.Source)
	fmt.Fprintf(&b, "source.sha256=%s\n", o.SourceSHA)
	fmt.Fprintf(&b, "core.sha256=%s\n", o.CoreSHA)
	fmt.Fprintf(&b, "core.version=%s\n", o.Version)
	fmt.Fprintf(&b, "backup=%s\n", o.Backup)
	return b.String()
}

// readInstalledCore reads the current core file. A symlink is refused: the
// managed core is always a plain file in the private bin directory.
func readInstalledCore(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("现有核心不是普通文件")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// installCoreFile backs up the current core and atomically installs the
// validated executable (0755). It performs no service action: the caller
// decides whether a running service has to be reloaded.
func installCoreFile(p config.Paths, source string, prepared *core.Prepared) (coreInstallOutcome, error) {
	out := coreInstallOutcome{
		Source: source, SourceSHA: prepared.SourceSHA256, CoreSHA: prepared.CoreSHA256,
		Version: prepared.Version, Backup: "none",
	}
	old, existed, rerr := readInstalledCore(p.Core)
	if rerr != nil {
		return out, &core.CheckError{Stage: "core.install.backup", Cause: "读取现有核心失败: " + rerr.Error(), Retryable: true, Hint: "检查 bin 目录权限"}
	}
	if existed {
		sum := sha256.Sum256(old)
		out.PreviousSHA = hex.EncodeToString(sum[:])
		if out.PreviousSHA == out.CoreSHA {
			// Same bytes: nothing to back up, nothing to restart.
			out.Unchanged = true
			return out, nil
		}
	}
	fresh, err := os.ReadFile(prepared.Path)
	if err != nil {
		return out, &core.CheckError{Stage: "core.install", Cause: "读取校验后的核心失败", Retryable: true, Hint: "重新执行 sb core-install"}
	}
	if existed {
		if berr := store.WriteFileAtomic(p.CoreBak, old, 0o755); berr != nil {
			return out, &core.CheckError{Stage: "core.install.backup", Cause: "备份当前核心失败: " + berr.Error(), Retryable: true, Hint: "检查 bin 目录权限"}
		}
		out.Backup = "ok"
	}
	if werr := store.WriteFileAtomic(p.Core, fresh, 0o755); werr != nil {
		return out, &core.CheckError{Stage: "core.install.write", Cause: "安装新核心失败: " + werr.Error(), Retryable: true, Hint: "检查 bin 目录权限"}
	}
	return out, nil
}

// coreInstallWorkDir creates the private directory a candidate is validated in.
// The caller removes it when the install is done.
func coreInstallWorkDir(p config.Paths) (string, error) {
	work, err := os.MkdirTemp(p.RunDir, "core-install-")
	if err != nil {
		return "", &core.CheckError{Stage: "core.install", Cause: "无法创建临时校验目录: " + err.Error(), Retryable: true, Hint: "检查 run 目录权限"}
	}
	return work, nil
}

// prepareCore resolves and validates one candidate inside work.
func prepareCore(p config.Paths, name, expectSHA, work string, run core.Runner) (*core.Prepared, string, error) {
	source, err := core.ResolveCandidate(coreScanDirs(p), name)
	if err != nil {
		return nil, "", err
	}
	prepared, perr := core.PrepareCandidate(source, expectSHA, work, run)
	if perr != nil {
		return nil, source, perr
	}
	return prepared, source, nil
}

// cmdCoreInstall installs a local file as the managed core. When the service is
// running the replacement goes through the existing core-replace flow; a failure
// restores the previous core and the previous service and reports what is
// actually true afterwards. A stopped service is never started.
func (d *daemon) cmdCoreInstall(args []string) *Response {
	name, expect, ei := coreInstallArgs(args)
	if ei != nil {
		return &Response{OK: false, Error: ei}
	}
	work, werr := coreInstallWorkDir(d.p)
	if werr != nil {
		return &Response{OK: false, Revision: d.st.Revision, Output: "core-install=failed\n", Error: installErrInfo(werr)}
	}
	defer os.RemoveAll(work)
	prepared, source, err := prepareCore(d.p, name, expect, work, d.coreRun)
	if err != nil {
		out := "core-install=failed\n"
		if source != "" {
			out += "source=" + source + "\n"
		}
		return &Response{OK: false, Revision: d.st.Revision, Output: out, Error: installErrInfo(err)}
	}
	defer prepared.Cleanup()
	out, ierr := installCoreFile(d.p, source, prepared)
	if ierr != nil {
		return &Response{OK: false, Revision: d.st.Revision, Output: "core-install=failed\n" + out.lines(), Error: installErrInfo(ierr)}
	}
	return d.finishCoreInstall(out)
}

// finishCoreInstall reloads a running service for the freshly installed core
// and turns every outcome into a truthful reply.
func (d *daemon) finishCoreInstall(out coreInstallOutcome) *Response {
	base := out.lines()
	if out.Unchanged || !d.st.Desired.Running || !d.sup.Running() {
		// Never start a service the user did not ask to run; an unchanged core
		// needs no restart either.
		return &Response{OK: true, Revision: d.st.Revision, Output: "core-install=ok\nrestart=skipped\n" + base + d.stateLines("unchanged")}
	}
	d.invalidateOps("核心已替换")
	// A started generation proves the reload got as far as replacing the running
	// process: only then does a failure leave a process that must be replaced
	// back. Anything earlier left the old process untouched.
	genBefore := d.liveGen
	if ei := d.reloadConfig(core.ReasonCoreReplace); ei != nil {
		return d.coreInstallFailed(out, ei, d.liveGen != genBefore)
	}
	d.st.LastVerified = time.Now().Unix()
	d.log.Log("core", "info", "已安装本地核心 version=%s sha256=%s backup=%s source=%s", out.Version, out.CoreSHA, out.Backup, out.Source)
	if perr := persistState(d); perr != nil {
		return &Response{OK: false, Revision: d.st.Revision, Output: "core-install=failed\nrestart=ok\n" + base + d.stateLines("changed"),
			Error: &ErrorInfo{Stage: "state.write", Cause: "新核心已生效但状态落盘失败: " + perr.Error(), Retryable: true, Hint: "检查 run 目录权限；执行 sb status 查看实际状态"}}
	}
	return &Response{OK: true, Revision: d.st.Revision, Output: "core-install=ok\nrestart=ok\n" + base + d.stateLines("changed") + fmt.Sprintf("core.pid=%d\n", d.sup.PID())}
}

// coreInstallFailed puts the previous core back and restores the service when
// the replacement tore it down or left a process of the rejected generation
// running. The reported state is the state that is real.
func (d *daemon) coreInstallFailed(out coreInstallOutcome, cause *ErrorInfo, started bool) *Response {
	if out.Backup != "ok" {
		// Nothing to go back to: the installed file is the only core on disk.
		return &Response{OK: false, Revision: d.st.Revision, Output: "core-install=failed\nrestart=failed\n" + out.lines() + d.stateLines("changed"),
			Error: cause}
	}
	// The backup slot holds exactly the file that was serving a moment ago.
	if serr := swapCoreKeepingBackup(d.p); serr != nil {
		d.log.Log("core", "error", "恢复原核心失败: %v", serr)
		return &Response{OK: false, Revision: d.st.Revision, Output: "core-install=failed\nrestart=failed\ncore.restored=false\n" + out.lines() + d.stateLines("changed"),
			Error: &ErrorInfo{Stage: "core.install.restore", Cause: cause.Cause + "；恢复原核心失败: " + serr.Error(), Retryable: false,
				Hint: "手动把 " + d.p.CoreBak + " 恢复为 " + d.p.Core + " 后执行 sb start", Detail: cause.Detail}}
	}
	// The rejected core is not a rollback target: drop it instead of leaving a
	// known-bad binary in the backup slot.
	_ = os.Remove(d.p.CoreBak)
	out.Backup = "none"
	line := "core-install=failed\nrestart=failed\ncore.restored=true\n" + out.lines()
	if d.st.Desired.Running && (!d.sup.Running() || started) {
		// The replacement took the service down or left a process of the rejected
		// generation running: bring it back with the restored core.
		rei := d.restoreRunningService("新核心已换回原文件", cause.Cause, true)
		return &Response{OK: false, Revision: d.st.Revision, Output: line + d.stateLines("rolled_back"), Error: rei}
	}
	// The previous core is back and still serving: the reload failed before it
	// touched the running process.
	return &Response{OK: false, Revision: d.st.Revision, Output: line + d.stateLines("rolled_back"), Error: cause}
}

// coreInstallOfflineRefusal explains why an offline install refuses to run.
func coreInstallOfflineRefusal(p config.Paths, st store.State) *ErrorInfo {
	if running, pid := localCoreRunning(p, st); running {
		return &ErrorInfo{Stage: "core.install", Cause: fmt.Sprintf("核心仍在运行 pid=%d，离线安装不会替换正在使用的核心", pid),
			Retryable: true, Hint: "执行 sb stop 后再执行 sb core-install"}
	}
	if _, err := os.Stat(p.Lease); err == nil {
		return &ErrorInfo{Stage: "core.install", Cause: "仍存在接管租约，旧规则可能仍在生效",
			Retryable: true, Hint: "执行 sb recover 或 sb stop 撤销接管后再安装"}
	}
	return nil
}

// offlineCoreInstall installs a candidate while no manager is running. It never
// starts the core and never touches the takeover, and it refuses while a core
// process or a takeover lease is still present: replacing the binary under a
// live service is not a safe operation.
func offlineCoreInstall(p config.Paths, args []string) int {
	name, expect, ei := coreInstallArgs(args)
	if ei != nil {
		return fail("core-install", ei)
	}
	var out coreInstallOutcome
	var rej *ErrorInfo
	uerr := store.WithLock(p.Lock, func() error {
		st, lerr := store.Load(p.State)
		if lerr != nil {
			return lerr
		}
		if rei := coreInstallOfflineRefusal(p, st); rei != nil {
			rej = rei
			return fmt.Errorf("%s", rei.Cause)
		}
		work, werr := coreInstallWorkDir(p)
		if werr != nil {
			rej = installErrInfo(werr)
			return werr
		}
		defer os.RemoveAll(work)
		prepared, source, perr := prepareCore(p, name, expect, work, offlineCoreRun)
		if perr != nil {
			rej = installErrInfo(perr)
			return perr
		}
		defer prepared.Cleanup()
		installed, ierr := installCoreFile(p, source, prepared)
		out = installed
		if ierr != nil {
			rej = installErrInfo(ierr)
			return ierr
		}
		return nil
	})
	if rej != nil {
		return fail("core-install", rej)
	}
	if uerr != nil {
		return lockError(p, "core-install", uerr)
	}
	NewLogger(p.LogsDir).Log("service", "info", "离线安装本地核心 version=%s sha256=%s backup=%s source=%s", out.Version, out.CoreSHA, out.Backup, out.Source)
	fmt.Printf("core-install=ok\ndaemon=not_running\nrestart=skipped\n%s", out.lines())
	if out.Unchanged {
		fmt.Print("note=核心文件未变化，未重启任何服务\n")
	} else {
		fmt.Print("note=核心已替换，服务未运行；执行 sb start 后生效\n")
	}
	return 0
}
