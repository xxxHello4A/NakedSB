package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/events"
	"nakedsb.local/manager/internal/netrules"
)

// writeFakeProc creates a fake /proc/<pid> entry: exe points at the given
// binary and stat carries the recorded start time (field 22).
func writeFakeProc(t *testing.T, p config.Paths, pid int, exe string, ticks uint64) {
	t.Helper()
	dir := filepath.Join(p.ProcDir, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
	fields := make([]string, 20)
	fields[0] = "S"
	for i := 1; i < 19; i++ {
		fields[i] = "1"
	}
	fields[19] = strconv.FormatUint(ticks, 10)
	stat := fmt.Sprintf("%d (sing-box) %s\n", pid, strings.Join(fields, " "))
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A core process left over from an unclean exit is only terminated when it is
// provably this manager's core (executable path + start time); anything else is
// forgotten, never killed by name.
func TestInitReconcilesOrphanCore(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)

	t.Run("确认为本管理器遗留", func(t *testing.T) {
		writeFakeProc(t, p, 4242, p.Core, 987654)
		d := newTestDaemon(t, p, false)
		d.st.Core.PID = 4242
		d.st.Core.StartTicks = 987654
		d.st.Desired.Running = false
		d.persist()
		var signals []syscall.Signal
		var pids []int
		d.killProc = func(pid int, sig syscall.Signal) error {
			pids = append(pids, pid)
			signals = append(signals, sig)
			return os.RemoveAll(filepath.Join(p.ProcDir, strconv.Itoa(pid)))
		}
		d.reconcileOrphanCore()
		if len(pids) == 0 || pids[0] != 4242 || signals[0] != syscall.SIGTERM {
			t.Fatalf("必须先向遗留核心发 SIGTERM: pids=%v signals=%v", pids, signals)
		}
		if d.st.Core.PID != 0 || d.st.Core.StartTicks != 0 {
			t.Errorf("遗留记录必须清空: pid=%d ticks=%d", d.st.Core.PID, d.st.Core.StartTicks)
		}
		if st := readState(t, p); st.Core.PID != 0 {
			t.Errorf("state.json 中的遗留 pid 必须清空: %d", st.Core.PID)
		}
	})

	t.Run("同名但不是本管理器的进程", func(t *testing.T) {
		// A recycled pid that now runs something else must never be killed.
		writeFakeProc(t, p, 4243, "/system/bin/sh", 111)
		d := newTestDaemon(t, p, false)
		d.st.Core.PID = 4243
		d.st.Core.StartTicks = 111
		d.persist()
		killed := 0
		d.killProc = func(pid int, sig syscall.Signal) error {
			killed++
			return nil
		}
		d.reconcileOrphanCore()
		if killed != 0 {
			t.Fatalf("不得按名字杀进程: killed=%d", killed)
		}
		if d.st.Core.PID != 0 {
			t.Errorf("过期的 pid 记录必须清空: %d", d.st.Core.PID)
		}
	})

	t.Run("启动时间不匹配（pid 被复用）", func(t *testing.T) {
		writeFakeProc(t, p, 4244, p.Core, 555)
		d := newTestDaemon(t, p, false)
		d.st.Core.PID = 4244
		d.st.Core.StartTicks = 999 // recorded a different start time
		d.persist()
		killed := 0
		d.killProc = func(pid int, sig syscall.Signal) error {
			killed++
			return nil
		}
		d.reconcileOrphanCore()
		if killed != 0 {
			t.Fatalf("启动时间不匹配的 pid 不得被终止: killed=%d", killed)
		}
		if d.st.Core.PID != 0 || d.st.Core.StartTicks != 0 {
			t.Errorf("过期记录必须清空: %+v", d.st.Core)
		}
		logs, _ := d.log.Tail("core", "", 20)
		if !strings.Contains(strings.Join(logs, "\n"), "启动时间不匹配") {
			t.Errorf("必须记录忽略原因: %v", logs)
		}
	})

	t.Run("进程已不存在", func(t *testing.T) {
		d := newTestDaemon(t, p, false)
		d.st.Core.PID = 999999
		d.st.Core.StartTicks = 1
		d.persist()
		killed := 0
		d.killProc = func(pid int, sig syscall.Signal) error {
			killed++
			return nil
		}
		d.reconcileOrphanCore()
		if killed != 0 {
			t.Errorf("不存在的进程不得被终止: %d", killed)
		}
		if d.st.Core.PID != 0 {
			t.Errorf("过期记录必须清空: %d", d.st.Core.PID)
		}
	})
}

// Deleting a flag file re-enables the module: the service must keep running,
// while a real disable stops it and a re-enable restores the remembered intent.
func TestInotifyDistinguishesDeleteReEnable(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := os.MkdirAll(p.ModuleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}

	// A notification about `disable` that is already gone = re-enable.
	if exit := d.onFsEvent(events.FsEvent{File: "disable", Kind: events.FsDisable, At: time.Now().Unix()}); exit {
		t.Fatal("删除 disable 不得停止服务")
	}
	if !d.sup.Running() {
		t.Error("核心必须继续运行")
	}
	if !d.st.Desired.Running {
		t.Error("期望运行状态不得被改写")
	}
	if d.moduleDisabled {
		t.Error("不得记录为已禁用")
	}
	// The same for a deleted `remove` flag.
	if exit := d.onFsEvent(events.FsEvent{File: "remove", Kind: events.FsRemove, At: time.Now().Unix()}); exit {
		t.Fatal("删除 remove 不得停止服务")
	}
	if !d.sup.Running() {
		t.Error("卸载取消后核心必须继续运行")
	}

	// A real disable flag stops the service.
	if err := os.WriteFile(filepath.Join(p.ModuleDir, "disable"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if exit := d.onFsEvent(events.FsEvent{File: "disable", Kind: events.FsDisable, At: time.Now().Unix()}); !exit {
		t.Fatal("disable 文件存在时必须停服")
	}
	if !d.st.Desired.Running || !readState(t, p).Desired.Running {
		t.Error("禁用必须保留内存与磁盘运行意图")
	}
	if !d.moduleDisabled || !d.preDisableRunning {
		t.Errorf("必须记住禁用前的运行意图: disabled=%t pre=%t", d.moduleDisabled, d.preDisableRunning)
	}
	if d.sup.Running() {
		t.Error("模块禁用后核心必须停止")
	}
	if dp.removeCount() == 0 {
		t.Error("模块禁用必须先撤销接管")
	}

	// Re-enabling restores the remembered intent: core and takeover come back.
	if err := os.Remove(filepath.Join(p.ModuleDir, "disable")); err != nil {
		t.Fatal(err)
	}
	if exit := d.onFsEvent(events.FsEvent{File: "disable", Kind: events.FsEnable, At: time.Now().Unix()}); exit {
		t.Fatal("重新启用不得停止服务")
	}
	if !d.st.Desired.Running {
		t.Error("重新启用必须恢复期望运行状态")
	}
	if !d.sup.Running() {
		t.Error("重新启用必须重新启动核心")
	}
	if dp.applyCount() == 0 {
		t.Error("重新启用必须恢复接管")
	}
	logs, _ := d.log.Tail("service", "", 50)
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "不停服") {
		t.Errorf("必须记录“不停服”的分支: %v", logs)
	}
	if !strings.Contains(joined, "重新启用") {
		t.Errorf("必须记录重新启用: %v", logs)
	}
}

// An inotify overflow re-reads the real flag files: nothing is left running when
// the module is being removed, and a harmless overflow keeps the service as is.
func TestFsEventOverflowSignals(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := os.MkdirAll(p.ModuleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}

	// No flag file: the service keeps running after re-reading the flags.
	if exit := d.onFsEvent(events.FsEvent{Overflow: true, At: time.Now().Unix()}); exit {
		t.Fatal("无标志文件时溢出不得停服")
	}
	if !d.sup.Running() || !d.st.Desired.Running {
		t.Error("无标志文件时服务必须保持不变")
	}

	// A real `remove` flag found after the overflow stops everything.
	if err := os.WriteFile(filepath.Join(p.ModuleDir, "remove"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if exit := d.onFsEvent(events.FsEvent{Overflow: true, At: time.Now().Unix()}); !exit {
		t.Fatal("溢出后读到 remove 标志必须停服")
	}
	if d.sup.Running() {
		t.Error("模块卸载后核心必须停止")
	}
	if dp.removeCount() == 0 {
		t.Error("模块卸载必须先撤销接管")
	}
	logs, _ := d.log.Tail("service", "", 50)
	if !strings.Contains(strings.Join(logs, "\n"), "inotify 溢出") {
		t.Errorf("必须记录溢出后的重读: %v", logs)
	}
}

// Leaving the daemon always asks the data plane to clean up - even when no lease
// exists - and reports a residue instead of swallowing it.
func TestCleanupReportsOrphanResidue(t *testing.T) {
	p := testPaths(t)

	t.Run("无租约残留必须报告", func(t *testing.T) {
		dp := newFakeDataPlane()
		dp.setRemoveErr(&netrules.Error{Stage: "remove", Kind: netrules.KindOrphan,
			Cause: "无租约但存在 NakedSB 残留对象，所有权不明，需人工核对", Retryable: false, Hint: "逐个核对残留对象",
			Detail: []string{"iptables -4 残留自有链: NSB_OUT"}})
		d := newTestDaemonWith(t, p, false, dp)
		if _, err := os.Stat(p.Lease); !os.IsNotExist(err) {
			t.Fatal("前置条件失败：不应存在租约")
		}
		d.cleanup()
		if dp.removeCount() != 1 {
			t.Fatalf("无租约时也必须调用 netrules.Remove 做残留检查: %d", dp.removeCount())
		}
		if d.exitCode == 0 {
			t.Error("残留必须体现在退出码上")
		}
		logs, _ := d.log.Tail("net", "", 50)
		joined := strings.Join(logs, "\n")
		if !strings.Contains(joined, "残留") {
			t.Errorf("必须报告残留: %v", logs)
		}
		if !strings.Contains(joined, "NSB_OUT") {
			t.Errorf("必须记录具体残留证据: %v", logs)
		}
	})

	t.Run("干净退出", func(t *testing.T) {
		dp := newFakeDataPlane()
		d := newTestDaemonWith(t, p, false, dp)
		d.cleanup()
		if dp.removeCount() != 1 {
			t.Fatalf("退出时必须核验一次数据面: %d", dp.removeCount())
		}
		if d.exitCode != 0 {
			t.Errorf("干净退出不得设置失败码: %d", d.exitCode)
		}
		logs, _ := d.log.Tail("net", "", 50)
		if !strings.Contains(strings.Join(logs, "\n"), "无残留") {
			t.Errorf("应记录核验结论: %v", logs)
		}
	})
}
