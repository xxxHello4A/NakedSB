package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/freezer"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

func modeBusy() *ErrorInfo {
	return &ErrorInfo{Stage: "mode.busy", Cause: "请先停止服务并等待管理器退出", Hint: "确认接管已撤销后再选模式"}
}
func offlineMode(p config.Paths, args []string) *Response {
	if len(args) != 1 || (args[0] != "hybrid" && args[0] != "tproxy") {
		return &Response{Error: &ErrorInfo{Stage: "cli", Cause: "用法：sb mode hybrid|tproxy"}}
	}
	if err := verifyPrivatePaths(p); err != nil {
		return &Response{Error: &ErrorInfo{Stage: "paths", Cause: err.Error()}}
	}
	busy := errors.New("busy")
	st, err := updateState(p, func(s *store.State) error {
		_, le := os.Lstat(p.Lease)
		if s.Desired.Running || s.Core.PID != 0 || s.Network.State != "down" || !os.IsNotExist(le) {
			return busy
		}
		s.Desired.Mode = args[0]
		return nil
	})
	if errors.Is(err, busy) {
		return &Response{Error: modeBusy()}
	}
	if err != nil {
		return stateFailure(err)
	}
	return &Response{OK: true, Revision: st.Revision, Output: "mode=" + st.Desired.Mode + "\n"}
}

// A TEST-NET-1 address avoids contacting a public service. Only the explicit
// doctor command performs one IPv4 handshake; no payload, no DNS, no polling.
// A successful dial alone is not sufficient: match the precise reverse tuple
// in procfs, ESTABLISHED state, and the accepted inode owned by this generation.
const testTCP = "192.0.2.1:443"

func acceptedByCore(p config.Paths, c store.CoreInfo, local *net.TCPAddr, hybrid bool) bool {
	if c.PID <= 1 || c.StartTicks == 0 || core.StartTicks(p.ProcDir, c.PID) != c.StartTicks {
		return false
	}
	serverIP, serverPort := "192.0.2.1", 443
	if hybrid {
		serverIP, serverPort = "127.0.0.1", config.RedirectPort
	}
	rows, err := os.ReadFile(filepath.Join(p.ProcDir, "net/tcp"))
	if err != nil {
		return false
	}
	owners := map[string]bool{}
	for _, line := range strings.Split(string(rows), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[3] != "01" || f[9] == "0" {
			continue
		}
		ip, port, e := netrules.DecodeProcAddr(f[1])
		if e != nil || ip != serverIP || port != serverPort {
			continue
		}
		ip, port, e = netrules.DecodeProcAddr(f[2])
		if e == nil && port == local.Port && local.IP.Equal(net.ParseIP(ip)) {
			owners["socket:["+f[9]+"]"] = true
		}
	}
	if len(owners) == 0 {
		return false
	}
	dir := filepath.Join(p.ProcDir, strconv.Itoa(c.PID), "fd")
	files, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, f := range files {
		link, e := os.Readlink(filepath.Join(dir, f.Name()))
		if e == nil && owners[link] {
			return core.StartTicks(p.ProcDir, c.PID) == c.StartTicks
		}
	}
	return false
}

func probeTransparentTCP(ctx context.Context, p config.Paths, st store.State, nr dataPlane) (bool, string) {
	if p.TestRoot != "" || nr == nil {
		return false, "隔离环境不发起透明探测"
	}
	live, err := nr.Status(ctx)
	if err != nil || live == nil || !live.Up() || live.Scope != "all" {
		return false, "结构核验未通过，未发起连接"
	}
	if os.Geteuid() != 0 || os.Getegid() == netrules.CoreGID {
		return false, "诊断进程未纳入透明接管"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", testTCP)
	if err != nil {
		return false, "IPv4 透明 TCP 握手未完成"
	}
	defer conn.Close()
	a, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return false, "无法核对本地连接"
	}
	// Accept can trail connect by a scheduler turn. Bound the verification
	// window; no retry dials and no timer exists outside this command.
	for _, pause := range []time.Duration{0, 10, 30, 70, 120} {
		if pause > 0 {
			select {
			case <-ctx.Done():
				return false, "握手后核验超时"
			case <-time.After(pause * time.Millisecond):
			}
		}
		if acceptedByCore(p, st.Core, a, st.Desired.Mode == "hybrid") {
			return true, "IPv4 透明 TCP 握手成功，核心已接收；未检测外网可达性"
		}
	}
	return false, "握手已返回，未能确认核心接收（连接过早关闭或无权读 /proc）"
}

func runtimeChecks(ctx context.Context, p config.Paths, st store.State, daemonRunning bool, nr dataPlane, add func(string, bool, string, string)) {
	if !daemonRunning {
		add("cgroup.manager", false, "管理器未运行，未检查调用方的组", "启动后检查")
		return
	}
	safe, desc := freezer.Inspect(p.ProcDir, 0)
	add("cgroup.manager", safe, desc, "检查冻结组权限，停止服务后重启")
	if st.Core.PID <= 1 || st.Core.StartTicks == 0 || core.StartTicks(p.ProcDir, st.Core.PID) != st.Core.StartTicks {
		add("cgroup.core", false, "核心未运行或身份待确认", "检查核心状态")
		return
	}
	safeCore, desc := freezer.Inspect(p.ProcDir, st.Core.PID)
	add("cgroup.core", safeCore, desc, "先停止接管并检查冻结组")
	if !safe || !safeCore {
		return
	}
	switch {
	case st.Desired.Scope == "all" && st.Desired.Running:
	case st.Desired.Scope == "exclude" && st.Desired.Running:
		// The diagnostic process itself is covered unless it was excluded, but
		// which apps are exempt is the user's list: probe from an included app.
		add("tcp4.transparent", false, "未实测：排除范围下的接管以实际应用为准", "在未被排除的应用中验证")
		return
	default:
		add("tcp4.transparent", false, "未实测：当前范围不包含诊断进程", "指定应用请在该应用中验证")
		return
	}
	ok, msg := probeTransparentTCP(ctx, p, st, nr)
	add("tcp4.transparent", ok, fmt.Sprintf("%s · %s", st.Desired.Mode, msg), "核对模式、端口和网络；失败时先恢复系统网络")
}
