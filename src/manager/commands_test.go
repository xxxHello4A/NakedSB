package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

// writeFakeCoreELF writes a syntactically valid AArch64 ELF header so the core
// validator accepts the file without needing a real sing-box binary.
func writeFakeCoreELF(t *testing.T, p config.Paths) {
	t.Helper()
	hdr := make([]byte, 128)
	hdr[0], hdr[1], hdr[2], hdr[3] = 0x7f, 'E', 'L', 'F'
	hdr[4] = 2                                     // ELFCLASS64
	hdr[5] = 1                                     // ELFDATA2LSB
	binary.LittleEndian.PutUint16(hdr[16:18], 2)   // ET_EXEC
	binary.LittleEndian.PutUint16(hdr[18:20], 183) // EM_AARCH64
	if err := os.WriteFile(p.Core, hdr, 0o755); err != nil {
		t.Fatal(err)
	}
}

// core-check must keep "the core is fine, the configuration is missing" apart
// from a broken core.
func TestCoreCheckSeparatesConfigMissing(t *testing.T) {
	p := testPaths(t)
	writeFakeCoreELF(t, p)
	run := func(ctx context.Context, path string, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "version" {
			return "sing-box version 1.14.10\n", nil
		}
		return "", nil
	}
	env := readEnv{p: p, coreRun: run}

	// No config.json and no run/effective.json.
	resp := coreCheckResponse(env)
	if resp.OK {
		t.Fatal("缺少配置时 core-check 不得报告成功")
	}
	if resp.Error == nil || resp.Error.Stage != "config.read" {
		t.Fatalf("必须区分为配置缺失: %+v", resp.Error)
	}
	if strings.HasPrefix(resp.Error.Stage, "core") {
		t.Fatal("不得把配置缺失误报为核心异常")
	}
	if !strings.Contains(resp.Output, "core=ok") || !strings.Contains(resp.Output, "config=missing") {
		t.Errorf("输出必须区分核心与配置: %q", resp.Output)
	}
	if !strings.Contains(resp.Output, "check=skipped") {
		t.Errorf("无配置时应跳过配置检查: %q", resp.Output)
	}

	// With a configuration the full check runs and passes.
	writeTestConfig(t, p)
	if err := rebuildEffectiveAt(p, false, nil, false); err != nil {
		t.Fatalf("rebuildEffectiveAt: %v", err)
	}
	resp = coreCheckResponse(env)
	if !resp.OK {
		t.Fatalf("有配置时 core-check 应通过: %+v", resp.Error)
	}
	if !strings.Contains(resp.Output, "config=ok") || !strings.Contains(resp.Output, "check=ok") {
		t.Errorf("应报告配置与检查结果: %q", resp.Output)
	}

	// A broken core is still reported as a core problem.
	bad := func(ctx context.Context, path string, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "version" {
			return "sing-box version 1.14.10\n", nil
		}
		return "FATAL decode config line 3", errors.New("exit status 1")
	}
	resp = coreCheckResponse(readEnv{p: p, coreRun: bad})
	if resp.OK {
		t.Fatal("配置检查失败时不得报告成功")
	}
	if resp.Error == nil || resp.Error.Stage != "core.check" {
		t.Fatalf("配置检查失败应归到 core.check: %+v", resp.Error)
	}
	if strings.Contains(resp.Error.Cause, "FATAL") {
		t.Errorf("不得泄漏核心输出: %s", resp.Error.Cause)
	}
}

// core-info must state whether the version is actually known.
func TestCoreInfoReportsVersionKnown(t *testing.T) {
	p := testPaths(t)
	writeFakeCoreELF(t, p)
	okRun := func(ctx context.Context, path string, args ...string) (string, error) {
		return "sing-box version 1.14.10\n", nil
	}
	resp := coreInfoResponse(readEnv{p: p, coreRun: okRun}, readSnapshot{st: store.Default()}, true)
	if !resp.OK {
		t.Fatalf("core-info 应成功: %+v", resp.Error)
	}
	if !strings.Contains(resp.Output, "core.version=1.14.10") || !strings.Contains(resp.Output, "core.version_known=true") {
		t.Errorf("必须输出已知版本: %q", resp.Output)
	}
	var doc struct {
		Disk core.Info `json:"disk"`
	}
	if err := json.Unmarshal(resp.JSON, &doc); err != nil {
		t.Fatalf("JSON 无法解析: %v", err)
	}
	if !doc.Disk.VersionKnown || doc.Disk.Version != "1.14.10" {
		t.Errorf("JSON 必须含 version_known 与 version: %+v", doc.Disk)
	}

	// A valid binary that cannot report a version is still a valid file.
	badRun := func(ctx context.Context, path string, args ...string) (string, error) {
		return "", errors.New("exec format error")
	}
	resp = coreInfoResponse(readEnv{p: p, coreRun: badRun}, readSnapshot{st: store.Default()}, false)
	if !resp.OK {
		t.Fatalf("无法报告版本不应视为核心异常: %+v", resp.Error)
	}
	if !strings.Contains(resp.Output, "core.version_known=false") {
		t.Errorf("必须说明版本未知: %q", resp.Output)
	}
}

// A slow read must never block the event loop: it runs off the loop and its
// result is applied back through the operation channel.
func TestDispatchDoesNotBlockLoop(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}

	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	dp.setStatusHook(func() {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	})
	reply := make(chan *Response, 1)
	start := time.Now()
	if exit := d.dispatch(&req{req: Request{Verb: "status", Args: []string{"--json"}}, reply: reply}); exit {
		t.Fatal("status 不应请求退出")
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("dispatch 被慢读阻塞: %v", elapsed)
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("慢读未在后台启动")
	}

	// While the read is pending the loop still serves other requests at once.
	reply2 := make(chan *Response, 1)
	if exit := d.dispatch(&req{req: Request{Verb: "ui-scale", Args: []string{"get"}}, reply: reply2}); exit {
		t.Fatal("ui-scale 不应请求退出")
	}
	select {
	case r := <-reply2:
		if !r.OK {
			t.Fatalf("并发请求应成功: %+v", r.Error)
		}
	case <-time.After(time.Second):
		t.Fatal("事件循环被慢任务阻塞")
	}
	if len(reply) != 0 {
		t.Fatal("慢任务不应在完成前回复")
	}

	// The reader never writes state: the revision is untouched while it runs.
	rev := d.st.Revision
	close(release)
	var res *Response
	deadline := time.After(5 * time.Second)
	for res == nil {
		select {
		case op := <-d.opCh:
			d.onOpDone(op)
		case r := <-reply:
			res = r
		case <-deadline:
			t.Fatal("慢任务结果未回填")
		}
	}
	if !res.OK || len(res.JSON) == 0 {
		t.Fatalf("status 应返回 JSON: %+v", res)
	}
	if d.st.Revision != rev {
		t.Errorf("只读任务不得改写状态: %d -> %d", rev, d.st.Revision)
	}
}

// A read superseded by a state change is answered immediately, and its late
// result is discarded instead of racing the state.
func TestStaleReadResultIsDiscarded(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	dp.setStatusHook(func() {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	})
	reply := make(chan *Response, 1)
	d.dispatch(&req{req: Request{Verb: "status"}, reply: reply})
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("慢读未在后台启动")
	}
	// A scope change invalidates the in-flight read.
	rev := d.st.Revision
	d.invalidateOps("接管范围已变化")
	select {
	case r := <-reply:
		if r.OK {
			t.Fatal("被作废的读取不得报告成功")
		}
		if r.Error == nil || !strings.Contains(r.Error.Cause, "已取消") {
			t.Fatalf("必须明确告知已取消: %+v", r.Error)
		}
	case <-time.After(time.Second):
		t.Fatal("作废的读取未立即回复")
	}
	close(release)
	select {
	case op := <-d.opCh:
		d.onOpDone(op)
	case <-time.After(time.Second):
		t.Fatal("迟到的结果未回到事件循环")
	}
	if d.st.Revision != rev {
		t.Errorf("迟到结果不得改写状态: %d -> %d", rev, d.st.Revision)
	}
	select {
	case r := <-reply:
		t.Errorf("迟到结果不得再次回复: %+v", r)
	default:
	}
}

// The user stop cancels a pending verification window and every in-flight
// operation, and it cancels scheduled retries.
func TestStopCancelsPendingAndRetries(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.st.Retry.Core = store.RetryBudget{Attempts: 1, NextAt: time.Now().Add(time.Minute).Unix()}
	d.st.Retry.Network = store.RetryBudget{Attempts: 2, NextAt: time.Now().Add(time.Minute).Unix()}
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	verifyReply := make(chan *Response, 1)
	d.pending = &pendingVerify{gen: d.liveGen, deadline: time.Now().Add(time.Minute), reply: verifyReply, opID: "update"}

	resp := d.stopService(true)
	if !resp.OK {
		t.Fatalf("stop 应成功: %+v", resp.Error)
	}
	pv := <-verifyReply
	if pv.OK {
		t.Fatal("停止后配置验证必须被取消而不是报告成功")
	}
	if pv.Error == nil || pv.Error.Stage != "config.verify" {
		t.Fatalf("必须说明验证被取消: %+v", pv.Error)
	}
	if d.pending != nil {
		t.Error("验证窗口必须关闭")
	}
	if d.st.Retry.Core.NextAt != 0 || d.st.Retry.Network.NextAt != 0 {
		t.Errorf("用户 stop 必须取消未执行的重试: %+v", d.st.Retry)
	}
	if d.st.Retry.Core.Attempts != 0 || d.st.Retry.Network.Attempts != 0 {
		t.Errorf("用户 stop 必须清空重试计数: %+v", d.st.Retry)
	}
	dl := d.nextDeadline()
	if dl.IsZero() || !d.exitAt.IsZero() && dl.After(d.exitAt.Add(time.Second)) {
		t.Errorf("剩余定时器只应是确定性退出: %v", dl)
	}
}

// parseScopeArg only accepts off|all|uid-list; the uid scope is rebuilt from
// the validated {package, uid, user} identity entries, never from bare numbers.
func TestParseScopeArg(t *testing.T) {
	if s, err := parseScopeArg("off", nil); err != nil || s.Kind != netrules.ScopeOff {
		t.Errorf("off 解析失败: %+v %v", s, err)
	}
	if s, err := parseScopeArg("all", nil); err != nil || s.Kind != netrules.ScopeAll {
		t.Errorf("all 解析失败: %+v %v", s, err)
	}
	if _, err := parseScopeArg("uid-list", nil); err == nil {
		t.Error("没有受管应用列表时 uid-list 必须报错")
	}
	entries := []store.UIDEntry{
		{Package: "com.example.a", UID: 10200, User: 0},
		{Package: "com.example.b", UID: 10201, User: 0},
	}
	if s, err := parseScopeArg("uid-list", entries); err != nil || s.Kind != netrules.ScopeUID || len(s.UIDs) != 2 {
		t.Errorf("uid-list 应从受管应用重建: %+v %v", s, err)
	}
	if _, err := parseScopeArg("uid:1000,1001", entries); err == nil {
		t.Error("裸 UID 列表必须被拒绝，引导使用 scope-apps")
	}
	if _, err := parseScopeArg("10200,10201", entries); err == nil {
		t.Error("裸 UID 列表必须被拒绝")
	}
	if _, err := parseScopeArg("bogus", nil); err == nil {
		t.Error("非法参数必须报错")
	}
}
