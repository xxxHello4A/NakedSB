// Command manager is the single NakedSB native process. One binary has two
// shapes: `manager daemon` is the resident event loop, every other verb is a
// one-shot client that talks to it over /data/adb/sing-box/run/sb.sock.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"nakedsb.local/manager/internal/config"
)

const version = "v0.3.11"

// verbs is the complete CLI surface from the stage-3 contract.
var verbs = map[string]bool{
	"mode": true, "daemon": true, "start": true, "stop": true, "restart": true, "recover": true,
	"status": true, "doctor": true, "logs": true, "core-check": true, "core-info": true,
	"config-check": true, "config-info": true, "save-url": true, "update": true,
	"rollback": true, "scope": true, "scope-apps": true, "tether": true, "autostart": true,
	"auto-update": true, "auto-update-interval": true, "panel": true, "panel-secret": true, "ui-scale": true,
	"probe": true, "core-list": true, "core-install": true,
	"stop-daemon": true,
}

func usage() {
	fmt.Fprint(os.Stderr, `NakedSB 管理器 `+version+`

用法：
  sb daemon                                  常驻事件循环（单实例）
  sb start | stop | restart | recover        服务控制（start/restart 会拉起管理器）
  sb stop-daemon                             让管理器守护进程退出（卸载脚本使用）
  sb status [--json]                         期望与实际分离的状态
  sb doctor [--json]                         只读诊断
  sb logs [--category core|service|net] [--level error|warn|info|debug] [--tail N]
  sb core-check | core-info                  核心文件校验
  sb config-check | config-info              配置校验与摘要
  sb save-url <BASE64URL>                    只保存 HTTPS 完整配置链接
  sb update                                  下载→校验→原子切换→验证，失败回滚
  sb rollback [config|core]                  回滚配置或核心
  sb mode hybrid|tproxy                      停止服务后设置透明代理模式
  sb scope [off|all|uid-list|exclude]        接管范围（exclude 使用已保存的应用列表）
  sb scope-apps <BASE64URL_JSON> [uid|exclude]  WebUI 传入 [{package,uid,user}]
  sb tether on|off                           热点 / USB 共享是否纳入接管
  sb probe [--json]                          只读连通诊断（不写状态、不自动定时）
  sb core-list [--json]                      列出可安装的本地核心候选文件
  sb core-install <文件名|序号/文件名> [sha256]  校验并安装本地核心（失败恢复旧核心）
  sb autostart on|off | auto-update on|off | panel on|off
  sb auto-update-interval get|set <15..43200>  自动更新间隔（分钟）
  sb panel-secret                            显示本机随机密钥（不写日志）
  sb ui-scale get|set <80..120>

管理器未运行时，只读命令与首次配置的写命令（save-url/update/autostart/
auto-update/auto-update-interval/panel/ui-scale/scope/scope-apps/tether/
core-install）在本地锁内直接执行；它们不会启动核心、不会建立接管，也不会
悄悄拉起管理器。probe 与 core-list 只读，离线同样可用。
`)
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(argv []string) int { return runAt(config.Default(), argv) }

func runAt(p config.Paths, argv []string) int {
	if len(argv) == 0 {
		usage()
		return 2
	}
	verb := argv[0]
	args := argv[1:]

	switch verb {
	case "help", "-h", "--help":
		usage()
		return 0
	case "daemon":
		if len(args) == 1 && args[0] == "--boot" {
			return runDaemon(p, true)
		}
		if len(args) > 0 {
			return 2
		}
		return runDaemon(p, false)
	case "version", "--version":
		fmt.Println("nakedsb " + version)
		return 0
	}
	if !verbs[verb] {
		fmt.Fprintf(os.Stderr, "nakedsb: 未知命令 %s\n", verb)
		usage()
		return 2
	}
	wantJSON := hasFlag(args, "--json")

	// start/restart bring the daemon up when it is not running yet; every other
	// verb must never silently spawn one.
	if (verb == "start" || verb == "restart") && !daemonSocketReady(p.Socket) {
		if err := spawnDaemon(p); err != nil {
			return fail(verb, &ErrorInfo{Stage: "client", Cause: "无法启动管理器: " + err.Error(), Retryable: true, Hint: "检查 logs/service.log"})
		}
		if !waitForSocket(p.Socket, 5*time.Second) {
			return fail(verb, &ErrorInfo{Stage: "client", Cause: "管理器未在限时内就绪，请检查服务日志中的冻结组与权限错误", Retryable: true, Hint: "执行 sb logs --category service 查看原因"})
		}
	}

	limit := 200 * time.Second
	switch verb {
	case "status":
		limit = 9 * time.Second
	case "doctor":
		limit = 65 * time.Second
	case "probe":
		// Four bounded measurements (2s + 3s + 3s + 4s) plus room for the reply.
		limit = 45 * time.Second
	case "core-list":
		limit = 20 * time.Second
	}
	switch verb {
	case "start", "restart", "recover", "rollback", "panel", "update", "core-install":
		limit = 10 * time.Minute
	}
	resp, err := callDaemon(p.Socket, Request{Verb: verb, Args: args}, limit)
	if err != nil {
		if verb == "stop" {
			return offlineStop(p)
		}
		if readOnlyLocal[verb] || offlineWrites[verb] {
			return runLocal(p, verb, args, wantJSON)
		}
		return fail(verb, daemonRequired(verb, err))
	}
	return printResponse(verb, resp, wantJSON)
}

// daemonRequired explains why a verb cannot work without the daemon.
func daemonRequired(verb string, cause error) *ErrorInfo {
	e := &ErrorInfo{Stage: "client", Kind: "no_daemon", Retryable: true, Hint: "执行 sb start 重新拉起管理器"}
	switch verb {
	case "recover":
		e.Cause = "管理器未运行（" + cause.Error() + "），无法重试接管"
		e.Hint = "执行 sb start 拉起管理器（会按期望意图恢复核心与接管）"
	case "rollback":
		e.Cause = "管理器未运行（" + cause.Error() + "），回滚配置或核心需要重启并核验接管"
		e.Hint = "执行 sb start 拉起管理器后再执行 sb rollback"
	default:
		e.Cause = "管理器未运行（" + cause.Error() + "）"
	}
	return e
}

// printResponse renders the daemon reply.
func printResponse(verb string, resp *Response, wantJSON bool) int {
	if resp == nil {
		return fail(verb, &ErrorInfo{Stage: "client", Cause: "管理器没有返回结果", Retryable: true})
	}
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

// fail prints the structured error contract on stderr.
func fail(verb string, e *ErrorInfo) int {
	fmt.Fprintf(os.Stderr, "nakedsb %s: 失败\n", verb)
	fmt.Fprintf(os.Stderr, "stage=%s\n", e.Stage)
	if e.Kind != "" {
		fmt.Fprintf(os.Stderr, "kind=%s\n", e.Kind)
	}
	fmt.Fprintf(os.Stderr, "cause=%s\n", e.Cause)
	fmt.Fprintf(os.Stderr, "retryable=%t\n", e.Retryable)
	if e.Hint != "" {
		fmt.Fprintf(os.Stderr, "hint=%s\n", e.Hint)
	}
	for i, d := range e.Detail {
		fmt.Fprintf(os.Stderr, "detail.%d=%s\n", i, d)
	}
	return 1
}

// spawnDaemon starts the resident daemon detached from the caller.
func spawnDaemon(p config.Paths) error {
	if err := p.EnsureDirs(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		exe = "/data/adb/modules/NakedSB/bin/manager"
	}
	logPath := filepath.Join(p.LogsDir, "service.log")
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	cmd := exec.Command(exe, "daemon")
	cmd.Stdin = nil
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	env := []string{"PATH=/system/bin:/system/xbin:/vendor/bin"}
	if config.Prefix() != "" {
		env = append(env, config.EnvRootKey+"="+config.Prefix())
	}
	cmd.Env = env
	return cmd.Start()
}

func waitForSocket(socket string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if daemonSocketReady(socket) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// logWriter adapts the core process output into the core log category.
type logWriter struct {
	d        *daemon
	category string
}

func (w *logWriter) Write(b []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		w.d.log.Log(w.category, "info", "%s", line)
	}
	return len(b), nil
}
