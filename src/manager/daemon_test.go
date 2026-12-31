package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

const testConfig = `{
  "$schema": "https://sing-box.sagernet.org/schema.json",
  "log": {"level": "info"},
  "dns": {"servers": [{"tag": "fake", "type": "fakeip", "inet4_range": "198.19.0.0/16"}], "rules": []},
  "inbounds": [
    {"tag": "tproxy4-in", "type": "tproxy", "listen": "127.0.0.1", "listen_port": 7893},
    {"tag": "tproxy6-in", "type": "tproxy", "listen": "::1", "listen_port": 7893},
    {"tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1", "listen_port": 7890}
  ],
  "outbounds": [
    {"tag": "proxy", "type": "vmess", "server": "a.example.com", "server_port": 443},
    {"tag": "direct", "type": "direct"}
  ],
  "route": {"rules": [{"action": "hijack-dns"}], "rule_set": []}
}`

// ---------------------------------------------------------------- item 6

// config.json exists but run/effective.json was deleted (uninstall cleanup):
// the derived config must be rebuilt before the core starts.
func TestStartDerivesEffectiveAfterRunDirCleaned(t *testing.T) {
	p := testPaths(t)
	writeTestConfig(t, p)
	d := newTestDaemon(t, p, true)
	if _, err := os.Stat(p.Effective); !os.IsNotExist(err) {
		t.Fatalf("前置条件失败: effective.json 应不存在")
	}
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("effective.json 缺失时 startCore 失败: %v", err)
	}
	defer d.shutdownCore(core.ReasonDaemonExit)
	if !d.sup.Running() {
		t.Fatal("核心应已启动")
	}
	data, err := os.ReadFile(p.Effective)
	if err != nil {
		t.Fatalf("effective.json 未重新派生: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	exp := m["experimental"].(map[string]any)
	if exp["cache_file"].(map[string]any)["path"] != p.CacheDB {
		t.Errorf("缓存路径未注入: %v", exp["cache_file"])
	}
	if _, ok := exp["clash_api"].(map[string]any)["secret"]; !ok {
		t.Errorf("面板密钥未注入: %v", exp["clash_api"])
	}
	// A stale derived file is refreshed even when it already exists.
	if err := os.WriteFile(p.Effective, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.ensureEffective(); err != nil {
		t.Fatalf("ensureEffective: %v", err)
	}
	data2, _ := os.ReadFile(p.Effective)
	if string(data2) == "{}" {
		t.Fatal("陈旧的 effective.json 未被刷新")
	}
}

func TestEnsureEffectiveFailsWithoutAnyConfig(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)
	writeTestConfig(t, p)
	if err := d.ensureEffective(); err != nil {
		t.Fatalf("有 config.json 时应可派生: %v", err)
	}
	if err := os.Remove(p.Config); err != nil {
		t.Fatal(err)
	}
	if err := d.ensureEffective(); err != nil {
		t.Fatalf("仅有 effective.json 时应允许启动: %v", err)
	}
	if err := os.Remove(p.Effective); err != nil {
		t.Fatal(err)
	}
	err := d.ensureEffective()
	if err == nil {
		t.Fatal("两份配置都缺失时必须拒绝启动")
	}
	if ce, ok := err.(*core.CheckError); !ok || !ce.Permanent {
		t.Fatalf("应为永久错误: %v", err)
	}
}

// ---------------------------------------------------------------- item 2

// restart must not arm the exit timer, and must clear one left by a stop.
func TestRestartNeverArmsExitTimer(t *testing.T) {
	p := testPaths(t)
	writeTestConfig(t, p)
	d := newTestDaemon(t, p, false)
	d.st.Desired.Running = true
	d.st.Core.StartedAt = time.Now().Unix()

	resp := d.restartService()
	if resp.OK {
		t.Fatalf("没有核心二进制时 restart 应报错: %+v", resp)
	}
	if !d.exitAt.IsZero() {
		t.Fatalf("restart 不得启动退出计时: %v", d.exitAt)
	}
	d.exitAt = time.Now().Add(400 * time.Millisecond)
	_ = d.restartService()
	if !d.exitAt.IsZero() {
		t.Fatalf("restart 应取消已安排的退出: %v", d.exitAt)
	}
	d.exitAt = time.Now().Add(400 * time.Millisecond)
	_ = d.ensureEffective()
	_ = d.cmdStart()
	if !d.exitAt.IsZero() {
		t.Fatalf("start 应取消已安排的退出: %v", d.exitAt)
	}
	// With no retry, no pending verification and no daily update the single
	// timer must be fully disarmed (no periodic wake-up).
	d.st.Retry = store.Retry{}
	if dl := d.nextDeadline(); !dl.IsZero() {
		t.Fatalf("无任务时定时器必须关闭: %v", dl)
	}
}

// restart inside a live supervisor generation keeps the daemon alive.
func TestRestartWithLiveSupervisorDoesNotExit(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	d := newTestDaemon(t, p, true)
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	defer d.shutdownCore(core.ReasonDaemonExit)
	firstGen := d.st.Core.Generation
	firstPID := d.sup.PID()

	d.exitAt = time.Now().Add(400 * time.Millisecond)
	_ = d.restartService()
	if !d.exitAt.IsZero() {
		t.Fatal("restart 不得触发 daemon 退出")
	}
	if d.st.Core.Generation <= firstGen {
		t.Errorf("restart 应产生新一代核心: %d -> %d", firstGen, d.st.Core.Generation)
	}
	if d.sup.Running() && d.sup.PID() == firstPID {
		t.Error("restart 后应运行新核心进程")
	}
}

// ---------------------------------------------------------------- item 3

// A due daily update without a saved link must return safely and re-arm.
func TestDailyUpdateWithoutRemoteReschedules(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)
	d.st.Desired.Running = true
	d.st.Desired.AutoUpdate = true
	d.nextUpdateAt = time.Now().Add(-time.Minute)

	d.onTimer()
	if d.updating {
		t.Fatal("没有链接时不应进入下载状态")
	}
	if d.nextUpdateAt.Before(time.Now().Add(23 * time.Hour)) {
		t.Fatalf("到期时间应前移到下一次: %v", d.nextUpdateAt)
	}
	select {
	case res := <-d.opCh:
		t.Fatalf("没有链接时不应产生后台结果: %+v", res)
	default:
	}
	lines, err := d.log.Tail("service", "", 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range lines {
		if strings.Contains(l, "自动更新跳过") {
			found = true
		}
	}
	if !found {
		t.Errorf("应记录跳过原因: %v", lines)
	}
	dl := d.nextDeadline()
	if dl.IsZero() || dl.Before(time.Now()) {
		t.Fatalf("定时器应指向未来: %v", dl)
	}
}

// A failing download must be single-flight, must not block on a nil reply and
// must re-arm for the next day.
func TestDailyUpdateDownloadFailureIsSafe(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)
	d.st.Desired.Running = true
	d.st.Desired.AutoUpdate = true
	if err := config.SaveRemote(p, "https://example.com/config.json"); err != nil {
		t.Fatal(err)
	}
	d.fetch = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		return nil, context.DeadlineExceeded
	}
	d.nextUpdateAt = time.Now().Add(-time.Minute)
	d.onTimer()
	if !d.updating {
		t.Fatal("到期后应进入单飞下载")
	}
	select {
	case res := <-d.opCh:
		d.onOpDone(res)
	case <-time.After(3 * time.Second):
		t.Fatal("下载失败的结果未回传事件循环")
	}
	if d.updating {
		t.Fatal("单飞标志应已释放")
	}
	if d.st.Config.LastError == nil || *d.st.Config.LastError == "" {
		t.Errorf("失败原因应写入 state.Config.LastError")
	}
	if d.nextUpdateAt.Before(time.Now().Add(23 * time.Hour)) {
		t.Fatalf("失败后下一次到期应前移一天: %v", d.nextUpdateAt)
	}
	st := readState(t, p)
	if st.Config.LastError == nil {
		t.Error("state.json 应记录末次错误")
	}
	// A second trigger while a download is running is refused, not duplicated.
	d.updating = true
	reply := make(chan *Response, 1)
	d.startUpdate("manual", reply)
	select {
	case r := <-reply:
		if r.OK {
			t.Fatal("并发触发应被拒绝")
		}
	case <-time.After(time.Second):
		t.Fatal("并发触发未回复")
	}
	if !d.updating {
		t.Fatal("并发触发不得清掉进行中的标志")
	}
}

// Identical content: report unchanged, do not restart, do not block, and the
// daily-update anchor is not moved by a manual update.
func TestUpdateUnchangedContentIsNoOp(t *testing.T) {
	p := testPaths(t)
	writeTestConfig(t, p)
	d := newTestDaemon(t, p, false)
	d.st.Config.Generation = 4
	d.persist()
	if err := config.SaveRemote(p, "https://example.com/config.json"); err != nil {
		t.Fatal(err)
	}
	d.fetch = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		return []byte(testConfig), nil
	}
	anchor := time.Now().Add(3 * time.Hour).Truncate(time.Second)
	d.nextUpdateAt = anchor
	reply := make(chan *Response, 1)
	d.startUpdate("update", reply)
	var res *Response
	deadline := time.After(5 * time.Second)
	for res == nil {
		select {
		case op := <-d.opCh:
			d.onOpDone(op)
		case r := <-reply:
			res = r
		case <-deadline:
			t.Fatal("update 未在限时内完成")
		}
	}
	if !res.OK {
		t.Fatalf("内容相同时应成功: %+v", res.Error)
	}
	if !strings.Contains(res.Output, "update=unchanged") {
		t.Errorf("应报告 update=unchanged: %q", res.Output)
	}
	if d.updating {
		t.Fatal("单飞标志应释放")
	}
	if d.st.Config.Generation != 4 {
		t.Errorf("内容相同时不应推进配置代次: %d", d.st.Config.Generation)
	}
	if d.sup.Running() {
		t.Error("内容相同时不应重启核心")
	}
	if _, err := os.Stat(p.ConfigNew); !os.IsNotExist(err) {
		t.Error("候选文件应被清理")
	}
	if !d.nextUpdateAt.Equal(anchor) {
		t.Errorf("手动更新不得移动自动更新锚点: %v -> %v", anchor, d.nextUpdateAt)
	}
}

// ---------------------------------------------------------------- item 4

// A failed teardown keeps the core running, keeps the lease and refuses to exit.
func TestStopKeepsCoreWhenNetworkRemovalFails(t *testing.T) {
	p := testPaths(t)
	writeTestConfig(t, p)
	d := newTestDaemon(t, p, true)
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	defer d.shutdownCore(core.ReasonDaemonExit)
	// An unparsable lease makes Remove fail closed without touching the network.
	d.nr = netrules.New(netrules.Options{LeasePath: p.Lease, ProcRoot: p.ProcDir})
	if err := os.WriteFile(p.Lease, []byte("{not a lease"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.st.Desired.Running = true

	resp := d.stopService(true)
	if resp.OK {
		t.Fatal("撤流失败时 stop 不得报告成功")
	}
	if resp.Error == nil || resp.Error.Stage == "" {
		t.Fatalf("必须透传错误原因: %+v", resp.Error)
	}
	if !d.sup.Running() {
		t.Fatal("撤流失败时不得停核心")
	}
	if !d.exitAt.IsZero() {
		t.Fatalf("撤流失败时不得安排 daemon 退出: %v", d.exitAt)
	}
	if !d.st.Desired.Running {
		t.Error("核心仍在运行时 desired.running 应恢复到 true")
	}
	if _, err := os.Stat(p.Lease); err != nil {
		t.Error("失败后必须保留租约")
	}
	st := readState(t, p)
	if !st.Desired.Running {
		t.Error("state.json 中 desired.running 应恢复")
	}
	if st.Network.State == "down" {
		t.Error("失败时网络状态不应写成 down")
	}
}

// scope off must propagate a teardown failure instead of claiming success.
func TestScopeOffPropagatesRemovalFailure(t *testing.T) {
	p := testPaths(t)
	writeTestConfig(t, p)
	d := newTestDaemon(t, p, true)
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	defer d.shutdownCore(core.ReasonDaemonExit)
	d.nr = netrules.New(netrules.Options{LeasePath: p.Lease, ProcRoot: p.ProcDir})
	if err := os.WriteFile(p.Lease, []byte("{not a lease"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"

	resp := d.cmdScope([]string{"off"})
	if resp.OK {
		t.Fatal("撤流失败时 scope off 不得报告成功")
	}
	if resp.Error == nil || resp.Error.Cause == "" {
		t.Fatalf("必须透传失败原因: %+v", resp.Error)
	}
	if d.st.Network.State == "down" {
		t.Error("失败时网络状态不应写成 down")
	}
	if d.st.Desired.Scope != "off" {
		t.Errorf("用户范围意图应保留为 off: %s", d.st.Desired.Scope)
	}
	if !d.sup.Running() {
		t.Error("scope 切换不应停止核心")
	}
}

// With nothing installed, scope off succeeds and the network state is down.
func TestScopeOffSucceedsWithoutLease(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	resp := d.cmdScope([]string{"off"})
	if !resp.OK {
		t.Fatalf("无租约时 scope off 应成功: %+v", resp.Error)
	}
	if d.st.Network.State != "down" {
		t.Errorf("网络状态应为 down: %s", d.st.Network.State)
	}
}

// ---------------------------------------------------------------- item 5

// `sb stop` exits deterministically even with auto-update enabled.
func TestStopAlwaysArmsDeterministicExit(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)
	d.st.Desired.Running = true
	d.st.Desired.AutoUpdate = true
	d.nextUpdateAt = time.Now().Add(12 * time.Hour)

	resp := d.stopService(true)
	if !resp.OK {
		t.Fatalf("stop 失败: %+v", resp.Error)
	}
	if d.exitAt.IsZero() {
		t.Fatal("stop 必须安排确定性退出（即使开启自动更新）")
	}
	if !strings.Contains(resp.Output, "daemon=exiting") {
		t.Errorf("回复应说明 daemon 将退出: %q", resp.Output)
	}
	dl := d.nextDeadline()
	if dl.IsZero() || dl.After(d.exitAt.Add(time.Second)) {
		t.Fatalf("退出时间必须进入定时器: %v (exitAt=%v)", dl, d.exitAt)
	}
	if d.st.Desired.Running {
		t.Error("desired.running 应为 false")
	}
	// An in-process restart does not carry the exit timer.
	d2 := newTestDaemon(t, testPaths(t), false)
	d2.st.Desired.Running = true
	d2.exitAt = time.Now().Add(400 * time.Millisecond)
	_ = d2.restartService()
	if !d2.exitAt.IsZero() {
		t.Fatalf("restart 不得保留退出时间: %v", d2.exitAt)
	}
}

// Exiting releases the lock, retains the stable lock inode and rewrites nothing.
func TestCleanupReleasesLockWithoutRewritingState(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)
	d.st.Desired.Running = false
	saved, err := store.Save(p.State, d.st)
	if err != nil {
		t.Fatal(err)
	}
	d.st = saved
	before, err := os.ReadFile(p.State)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := store.AcquireLock(p.Lock)
	if err != nil {
		t.Fatal(err)
	}
	d.lock = lock
	// Unix socket paths are limited to ~100 bytes: use a short directory.
	sockDir, err := os.MkdirTemp("", "nsb")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	d.p.Socket = filepath.Join(sockDir, "sb.sock")
	ln, err := net.Listen("unix", d.p.Socket)
	if err != nil {
		t.Fatal(err)
	}
	d.ln = ln

	d.cleanup()

	if _, err := os.Stat(p.Lock); err != nil {
		t.Fatalf("退出后不得替换锁 inode: %v", err)
	}
	if _, err := os.Stat(d.p.Socket); !os.IsNotExist(err) {
		t.Fatalf("退出后不得残留 socket: %v", err)
	}
	after, err := os.ReadFile(p.State)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Errorf("退出前不得重写 state.json")
	}
	l2, err := store.AcquireLock(p.Lock)
	if err != nil {
		t.Fatalf("退出后锁应可重新获取: %v", err)
	}
	l2.Release()
}

// ---------------------------------------------------------------- item 8

// A rejected config must surface the stable code only, never sing-box output.
func TestRejectedConfigNeverLeaksCheckOutput(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)
	leakyOutput := `FATAL decode config at line 12: {"password":"hunter2-secret","uuid":"0f1e2d3c"}`
	newConfig := strings.Replace(testConfig, `"level": "info"`, `"level": "warn"`, 1)
	if err := config.SaveRemote(p, "https://example.com/config.json"); err != nil {
		t.Fatal(err)
	}
	d.fetch = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		return []byte(newConfig), nil
	}
	d.checkCore = func(path string, opts core.Options) (*core.Info, error) {
		if opts.Config == "" {
			return &core.Info{Version: "1.14.10"}, nil
		}
		_ = leakyOutput // the real checker would have seen exactly this text
		return nil, &core.CheckError{
			Stage: "core.check", Cause: core.CheckFailureSummary(2, 12),
			Hint: "检查协议、字段与 tag；旧配置未更改", Permanent: true,
			Code: core.CheckCodeFailed, ExitCode: 2, Line: 12,
		}
	}
	reply := make(chan *Response, 1)
	d.startUpdate("update", reply)
	deadline := time.After(5 * time.Second)
	var res *Response
	for res == nil {
		select {
		case op := <-d.opCh:
			d.onOpDone(op)
		case r := <-reply:
			res = r
		case <-deadline:
			t.Fatal("update 未在限时内完成")
		}
	}
	if res.OK {
		t.Fatal("配置被拒绝时应报错")
	}
	if res.Error == nil || !strings.Contains(res.Error.Cause, core.CheckCodeFailed) {
		t.Fatalf("错误应含固定错误码: %+v", res.Error)
	}
	if strings.Contains(res.Error.Cause, "hunter2") || strings.Contains(res.Error.Cause, "decode config") {
		t.Errorf("错误信息泄漏检查输出: %s", res.Error.Cause)
	}
	if _, err := os.Stat(p.ConfigNew); !os.IsNotExist(err) {
		t.Error("被拒绝的候选配置应删除")
	}
	if _, err := os.Stat(p.Config); !os.IsNotExist(err) {
		t.Error("配置被拒绝时不应替换现有 config.json")
	}
	st := readState(t, p)
	if st.Config.LastError != nil && strings.Contains(*st.Config.LastError, "hunter2") {
		t.Error("state 不得含检查原文")
	}
	lines, _ := d.log.Tail("service", "", 50)
	foundLog := false
	for _, l := range lines {
		if strings.Contains(l, "hunter2") || strings.Contains(l, "decode config") {
			t.Errorf("日志泄漏检查输出: %s", l)
		}
		if strings.Contains(l, "check failed: exit=2 line=12") {
			foundLog = true
		}
	}
	if !foundLog {
		t.Errorf("日志应记录 check failed: exit=N line=N: %v", lines)
	}
}
