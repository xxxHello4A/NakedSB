package main

import (
	"context"
	"errors"
	"fmt"
	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/stack"
	"nakedsb.local/manager/internal/store"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func stateFailure(err error) *Response {
	return &Response{Error: &ErrorInfo{Stage: "state.write", Cause: "状态未能持久化: " + err.Error(), Hint: "检查工作目录权限及剩余空间，再核对服务状态"}}
}
func bootID(p config.Paths) string {
	v, _ := os.ReadFile(filepath.Join(p.ProcDir, "sys/kernel/random/boot_id"))
	return strings.TrimSpace(string(v))
}

// Unknown is not evidence of a v4-only kernel. Keep the dual-stack
// configuration; probe must still reject unknown before writing any rule.
func useIPv6(p config.Paths) bool {
	enabled, err := stack.IPv6(p.ProcDir)
	return err != nil || enabled
}
func (d *daemon) readyOwned() bool {
	if !d.sup.Running() || d.liveGen == 0 {
		return false
	}
	if check, ok := d.nr.(ownedReadyPlane); ok {
		v6 := useIPv6(d.p)
		return check.OwnedReady(true, v6)
	}
	return d.nr.ListenersReady(true, useIPv6(d.p))
}

// Re-check all three pieces of identity immediately before every signal.
// A PID alone, including one from a previous boot, is never permission to kill.
func terminateRecorded(p config.Paths, c store.CoreInfo, send func(int, syscall.Signal) error) error {
	if c.PID == 0 {
		return nil
	}
	if c.PID <= 1 || c.StartTicks == 0 {
		return errors.New("进程身份缺失，拒绝发送信号")
	}
	dir := filepath.Join(p.ProcDir, strconv.Itoa(c.PID))
	matches := func() bool {
		if c.BootID != "" && bootID(p) != c.BootID {
			return false
		}
		ok, _ := coreProcessIdentity(p, c.PID, c.StartTicks)
		return ok
	}
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			return nil
		}
		if !matches() {
			return errors.New("进程身份变化或不可核验，停止操作已中断")
		}
		if err := send(c.PID, sig); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				return nil
			}
			return err
		}
		deadline := time.Now().Add(orphanKillWait)
		for time.Now().Before(deadline) {
			if _, e := os.Stat(dir); os.IsNotExist(e) {
				return nil
			}
			if b, e := os.ReadFile(dir + "/stat"); e == nil && strings.HasPrefix(string(b)[strings.LastIndex(string(b), ")")+1:], " Z ") {
				return nil
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	return errors.New("仍不能确认遗留核心已退出，请手动检查")
}

// Offline stop never spawns a daemon or installs rules. No unlink after unlock.
func offlineStop(p config.Paths) int {
	if err := verifyPrivatePaths(p); err != nil {
		return fail("stop", &ErrorInfo{Stage: "paths", Cause: err.Error()})
	}
	err := store.WithLock(p.Lock, func() error {
		s, e := store.Load(p.State)
		if e != nil {
			return e
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		nr := newNetManager(p)
		if e := nr.Remove(ctx); e != nil {
			return e
		}
		status, e := nr.Status(ctx)
		if e != nil {
			return e
		}
		if status == nil || status.State != "down" {
			return errors.New("网络未能验证为已撤销")
		}
		if e := terminateRecorded(p, s.Core, syscall.Kill); e != nil {
			return e
		}
		s.Desired.Running = false
		s.Core.PID = 0
		s.Core.StartTicks = 0
		s.Network = store.NetworkInfo{State: "down"}
		s.Monitors = store.Monitors{}
		s.Retry = store.Retry{}
		s.LastVerified = time.Now().Unix()
		_, e = store.Save(p.State, s)
		return e
	})
	if err != nil {
		return fail("stop", &ErrorInfo{Stage: "offline.stop", Cause: err.Error(), Hint: "保留状态和租约，检查进程身份、管理锁及网络权限"})
	}
	fmt.Println("stop=ok\ndaemon=not_running\nnetwork=down")
	return 0
}

func verifyPrivatePaths(p config.Paths) error {
	for _, name := range []string{p.DataRoot, p.RunDir, p.ConfigDir, p.CacheDir, p.BinDir, p.LogsDir, p.UIDir, p.OwnerFile, p.Lock, p.State, p.Lease, p.Socket, p.Config, p.Effective, p.PanelKey, p.Remote} {
		f, err := os.Lstat(name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("拒绝符号链接: %s", name)
		}
	}
	if p.TestRoot == "" {
		b, e := os.ReadFile(p.OwnerFile)
		if e != nil || strings.TrimSpace(string(b)) != config.ModuleID {
			return errors.New("未识别 NakedSB 数据目录，请检查安装状态")
		}
	}
	return nil
}
func panelOwned(p config.Paths, c store.CoreInfo) bool {
	if c.PID <= 1 || c.StartTicks == 0 || core.StartTicks(p.ProcDir, c.PID) != c.StartTicks {
		return false
	}
	dir := filepath.Join(p.ProcDir, strconv.Itoa(c.PID), "fd")
	fds, e := os.ReadDir(dir)
	if e != nil {
		return false
	}
	table, e := os.ReadFile(filepath.Join(p.ProcDir, "net/tcp"))
	if e != nil {
		return false
	}
	n := 0
	for _, l := range netrules.ParseProcNet(string(table), "tcp") {
		if l.Port != 9090 || l.State != "0A" || l.IP != "127.0.0.1" {
			continue
		}
		found := false
		for _, fd := range fds {
			link, _ := os.Readlink(filepath.Join(dir, fd.Name()))
			if link == "socket:["+l.Inode+"]" {
				found = true
				break
			}
		}
		if !found {
			return false
		}
		n++
	}
	return n > 0 && core.StartTicks(p.ProcDir, c.PID) == c.StartTicks
}
