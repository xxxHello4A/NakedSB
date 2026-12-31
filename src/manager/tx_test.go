package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/netrules"
)

// runningDaemon builds a daemon with the service running at the given scope.
func runningDaemon(t *testing.T, scope string) (config.Paths, *daemon, *fakeDataPlane) {
	t.Helper()
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Scope = scope
	if scope == "off" {
		dp.setStatus("down", "off")
	}
	if r := d.cmdStart(); !r.OK {
		t.Fatalf("前置启动失败: %+v", r.Error)
	}
	return p, d, dp
}

// writePanelUI installs the panel page so the panel switch really changes the
// derived run configuration.
func writePanelUI(t *testing.T, p config.Paths) {
	t.Helper()
	if err := os.MkdirAll(p.UIDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.UIIndex, []byte("<html></html>"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A candidate whose *derived* run configuration the real core rejects must be
// refused before anything live changes.
func TestTxDerivedCheckRejectsBeforeChange(t *testing.T) {
	p, d, _ := runningDaemon(t, "all")
	pid := d.sup.PID()
	gen := d.st.Config.Generation
	d.checkCore = func(path string, opts core.Options) (*core.Info, error) {
		if strings.Contains(opts.Config, "candidate-") {
			return nil, &core.CheckError{Stage: "core.check", Cause: "派生配置被核心拒绝", Retryable: false}
		}
		return &core.Info{Path: path, Version: "1.14.10", VersionKnown: true}, nil
	}
	newCfg := strings.Replace(testConfig, `"level": "info"`, `"level": "warn"`, 1)
	reply := startUpdateReply(t, p, d, newCfg)
	res := waitReply(t, reply)
	if res.OK {
		t.Fatal("派生配置校验失败不得报告成功")
	}
	if res.Error == nil || res.Error.Stage != "core.check" {
		t.Fatalf("必须报告核心校验阶段: %+v", res.Error)
	}
	if got, _ := os.ReadFile(p.Config); string(got) != testConfig {
		t.Error("旧配置必须保持不变")
	}
	if d.sup.PID() != pid || !d.sup.Running() {
		t.Error("旧核心必须仍在运行")
	}
	if d.st.Config.Generation != gen {
		t.Errorf("不得推进配置代次: %d -> %d", gen, d.st.Config.Generation)
	}
	if d.pending != nil {
		t.Error("不得进入验证窗口")
	}
	if _, err := os.Stat(p.ConfigNew); !os.IsNotExist(err) {
		t.Error("候选文件应被清理")
	}
	if !strings.Contains(res.Output, "config=unchanged") {
		t.Errorf("输出必须说明实际状态: %q", res.Output)
	}
}

// startUpdateReply drives a manual update to its final reply: the verification
// window is resolved the way the single timer would.
func startUpdateReply(t *testing.T, p config.Paths, d *daemon, body string) chan *Response {
	t.Helper()
	if err := config.SaveRemote(p, "https://example.com/config.json"); err != nil {
		t.Fatal(err)
	}
	d.fetch = func(ctx context.Context, link string, limit int64) ([]byte, error) { return []byte(body), nil }
	reply := make(chan *Response, 1)
	d.startUpdate("update", reply)
	deadline := time.After(5 * time.Second)
	for {
		select {
		case op := <-d.opCh:
			d.onOpDone(op)
		case r := <-reply:
			reply <- r
			return reply
		case <-deadline:
			t.Fatal("更新未在限时内完成")
		}
		if d.pending != nil {
			d.finishPending()
			return reply
		}
	}
}

// A manual rollback must propagate a failed reload to the caller and never
// report success while the service is not back.
func TestTxManualRollbackPropagatesFailure(t *testing.T) {
	p, d, _ := runningDaemon(t, "all")
	if err := os.WriteFile(p.ConfigBak, []byte(testConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	newCfg := strings.Replace(testConfig, `"level": "info"`, `"level": "warn"`, 1)
	if err := os.WriteFile(p.Config, []byte(newCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	d.checkCore = func(path string, opts core.Options) (*core.Info, error) {
		if strings.Contains(opts.Config, "candidate-") {
			return nil, &core.CheckError{Stage: "core.check", Cause: "回滚后的派生配置被拒绝", Retryable: false}
		}
		return &core.Info{Path: path, Version: "1.14.10", VersionKnown: true}, nil
	}
	r := d.cmdRollback([]string{"config"})
	if r.OK {
		t.Fatal("备份配置无法通过校验时回滚不得报告成功")
	}
	if r.Error == nil || r.Error.Stage != "core.check" {
		t.Fatalf("必须传播失败阶段: %+v", r.Error)
	}
	// An unusable backup never overwrites the good live configuration.
	if got, _ := os.ReadFile(p.Config); string(got) != newCfg {
		t.Error("不可用的备份不得覆盖当前配置")
	}
	if !d.sup.Running() {
		t.Error("核心必须仍在运行")
	}
	if !strings.Contains(r.Output, "core=running:true") {
		t.Errorf("必须暴露实际状态: %q", r.Output)
	}
	// With a working core the rollback succeeds and keeps the previous config as
	// the new backup (no backup is ever lost).
	d.checkCore = func(path string, opts core.Options) (*core.Info, error) {
		return &core.Info{Path: path, Version: "1.14.10", VersionKnown: true}, nil
	}
	r = d.cmdRollback([]string{"config"})
	if !r.OK {
		t.Fatalf("备份可用时回滚应成功: %+v", r.Error)
	}
	if got, _ := os.ReadFile(p.Config); string(got) != testConfig {
		t.Error("配置应已回滚到备份内容")
	}
	if got, _ := os.ReadFile(p.ConfigBak); string(got) != newCfg {
		t.Error("回滚前配置应保留为新的备份")
	}
	if !d.sup.Running() {
		t.Error("回滚后核心应仍在运行")
	}
}

// A failed panel switch is propagated, restores the previous derived config and
// brings the service back; the previous setting is never lost.
func TestTxPanelFailureRestoresService(t *testing.T) {
	p, d, dp := runningDaemon(t, "all")
	writePanelUI(t, p)
	pid := d.sup.PID()
	dp.setRemoveErr(&netrules.Error{Stage: "network.remove", Kind: netrules.KindUnknown, Cause: "模拟撤销失败"})
	r := d.cmdToggle([]string{"on"}, "panel")
	if r.OK {
		t.Fatal("面板开关失败不得报告成功")
	}
	if r.Error == nil {
		t.Fatal("必须说明失败原因")
	}
	if d.st.Desired.Panel {
		t.Error("面板设置必须恢复为关闭")
	}
	if st := readState(t, p); st.Desired.Panel {
		t.Error("磁盘上的面板设置也必须恢复")
	}
	if !d.sup.Running() {
		t.Error("核心必须仍在运行")
	}
	if pid != d.sup.PID() {
		t.Error("撤流失败时不得杀掉仍在服务的核心")
	}
	if r.Error == nil || r.Error.Stage != "network" || !strings.Contains(r.Error.Cause, "核心保持运行") {
		t.Fatalf("必须诚实说明撤流失败且核心未被停止: %+v", r.Error)
	}
	if !strings.Contains(r.Output, "panel=false") {
		t.Errorf("输出必须给出实际面板状态: %q", r.Output)
	}
	if d.st.Network.State == "up" {
		t.Error("撤流失败后不得把网络报成 up")
	}
}

// The panel switch is idempotent: an unchanged setting or an unchanged derived
// configuration never restarts the core.
func TestTxPanelSuccessAndIdempotent(t *testing.T) {
	p, d, _ := runningDaemon(t, "all")
	writePanelUI(t, p)
	gen0 := d.st.Core.Generation
	r := d.cmdToggle([]string{"on"}, "panel")
	if !r.OK {
		t.Fatalf("面板开关应成功: %+v", r.Error)
	}
	if !d.st.Desired.Panel || !readState(t, p).Desired.Panel {
		t.Error("面板设置应已保存")
	}
	if d.st.Core.Generation <= gen0 {
		t.Error("派生配置变化时应重启核心")
	}
	if !strings.Contains(r.Output, "network=up") {
		t.Errorf("必须报告实际网络状态: %q", r.Output)
	}
	gen1 := d.st.Core.Generation
	r = d.cmdToggle([]string{"on"}, "panel")
	if !r.OK {
		t.Fatalf("重复设置应成功: %+v", r.Error)
	}
	if d.st.Core.Generation != gen1 {
		t.Error("同内容不得重启核心")
	}
	if !strings.Contains(r.Output, "unchanged=true") {
		t.Errorf("必须说明未重启: %q", r.Output)
	}
}

// The verification window checks the measured takeover: scope off must really
// be down, and a residue is never reported as success.
func TestTxPendingScopeOffMustBeDown(t *testing.T) {
	p, d, dp := runningDaemon(t, "off")
	newCfg := strings.Replace(testConfig, `"level": "info"`, `"level": "warn"`, 1)
	reply := startVerifyWindow(t, p, d, newCfg)
	dp.setStatus("down", "off")
	d.finishPending()
	res := waitReply(t, reply)
	if !res.OK {
		t.Fatalf("关闭接管且状态为 down 时应成功: %+v", res.Error)
	}
	if !strings.Contains(res.Output, "network=down") || !strings.Contains(res.Output, "config=updated") {
		t.Errorf("必须报告实际最终状态: %q", res.Output)
	}
	if d.st.Network.State != "down" {
		t.Errorf("状态应为 down: %s", d.st.Network.State)
	}
}

func TestTxPendingScopeOffResidueFails(t *testing.T) {
	p, d, dp := runningDaemon(t, "off")
	newCfg := strings.Replace(testConfig, `"level": "info"`, `"level": "warn"`, 1)
	reply := startVerifyWindow(t, p, d, newCfg)
	dp.setStatus("up", "off") // residue while the desired scope is off
	d.finishPending()
	res := waitReply(t, reply)
	if res.OK {
		t.Fatal("关闭接管时仍有残留规则不得报告成功")
	}
	if res.Error == nil || res.Error.Stage != "network.verify" {
		t.Fatalf("必须报告网络待核验: %+v", res.Error)
	}
	if got, _ := os.ReadFile(p.Config); string(got) != testConfig {
		t.Error("配置应已回滚")
	}
}

// A generation that is alive but no longer owns its listeners does not make the
// update final.
func TestTxPendingListenerLossFails(t *testing.T) {
	p, d, dp := runningDaemon(t, "all")
	newCfg := strings.Replace(testConfig, `"level": "info"`, `"level": "warn"`, 1)
	reply := startVerifyWindow(t, p, d, newCfg)
	dp.mu.Lock()
	dp.listeners = false
	dp.mu.Unlock()
	d.finishPending()
	res := waitReply(t, reply)
	if res.OK {
		t.Fatal("核心未监听时不得报告成功")
	}
	if res.Error == nil || res.Error.Stage != "core.restart" {
		t.Fatalf("必须报告核心未就绪: %+v", res.Error)
	}
	if got, _ := os.ReadFile(p.Config); string(got) != testConfig {
		t.Error("配置应已回滚")
	}
}

// A failing commit-point state write aborts the configuration switch instead of
// reporting a success that was never written down.
func TestTxPersistFailureAbortsCommit(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	d := newTestDaemonWith(t, p, false, newFakeDataPlane())
	d.persist()
	gen := d.st.Config.Generation
	orig := persistState
	persistState = func(d *daemon) error { return errors.New("模拟写入失败") }
	t.Cleanup(func() { persistState = orig })
	newCfg := strings.Replace(testConfig, `"level": "info"`, `"level": "debug"`, 1)
	reply := startUpdateReply(t, p, d, newCfg)
	res := waitReply(t, reply)
	if res.OK {
		t.Fatal("状态写入失败不得报告成功")
	}
	if res.Error == nil || res.Error.Stage != "state.write" {
		t.Fatalf("必须报告状态写入失败: %+v", res.Error)
	}
	if got, _ := os.ReadFile(p.Config); string(got) != testConfig {
		t.Error("配置切换必须被撤销")
	}
	if d.st.Config.Generation != gen {
		t.Errorf("不得推进配置代次: %d -> %d", gen, d.st.Config.Generation)
	}
	if st := readState(t, p); st.Config.Generation != gen {
		t.Errorf("磁盘状态不应推进代次: %d", st.Config.Generation)
	}
}

// A late or cancelled result must never release the single-flight flag of a
// newer update, and must not touch any live file.
func TestTxLateResultDoesNotPolluteNewUpdate(t *testing.T) {
	p := testPaths(t)
	writeTestConfig(t, p)
	d := newTestDaemonWith(t, p, false, newFakeDataPlane())
	d.updating = true
	// A result whose operation is no longer booked.
	d.onOpDone(opResult{kind: opUpdate, opID: "update", token: 4242, data: []byte("stale")})
	if !d.updating {
		t.Error("迟到结果不得重置新更新的单飞标志")
	}
	if _, err := os.Stat(p.ConfigNew); !os.IsNotExist(err) {
		t.Error("迟到结果不得写 config.json.new")
	}
	// A result whose operation was cancelled while a newer update is running.
	tok := d.nextToken()
	d.ops[tok] = &asyncOp{token: tok, opID: "update", verb: "update", cancelled: true}
	d.onOpDone(opResult{kind: opUpdate, opID: "update", token: tok, reply: make(chan *Response, 1)})
	if !d.updating {
		t.Error("已取消结果不得重置新更新的单飞标志")
	}
	if _, err := os.Stat(p.ConfigNew); !os.IsNotExist(err) {
		t.Error("已取消结果不得写 config.json.new")
	}
}

// Offline update refuses to switch the configuration while a takeover lease is
// still present, and leaves both the configuration and the candidate alone.
func TestTxOfflineRefusesWithLease(t *testing.T) {
	p := testPaths(t)
	writeTestConfig(t, p)
	if err := os.WriteFile(p.Lease, []byte(`{"active":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := config.SaveRemote(p, "https://example.com/config.json"); err != nil {
		t.Fatal(err)
	}
	newCfg := strings.Replace(testConfig, `"level": "info"`, `"level": "error"`, 1)
	orig := downloadConfig
	downloadConfig = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		return []byte(newCfg), nil
	}
	t.Cleanup(func() { downloadConfig = orig })
	code, out := capture(t, func() int { return runLocal(p, "update", nil, false) })
	if code == 0 {
		t.Fatalf("存在租约时离线更新必须拒绝: %s", out)
	}
	if !strings.Contains(out, "stage=config.update") {
		t.Errorf("必须说明拒绝原因: %s", out)
	}
	if got, _ := os.ReadFile(p.Config); string(got) != testConfig {
		t.Error("被拒绝时不得改动 config.json")
	}
	if _, err := os.Stat(p.ConfigNew); !os.IsNotExist(err) {
		t.Error("被拒绝时不得留下 config.json.new")
	}
	if _, err := os.Stat(p.ConfigBak); !os.IsNotExist(err) {
		t.Error("被拒绝时不得改动备份")
	}
}
