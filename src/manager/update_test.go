package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/netrules"
)

// startVerifyWindow drives a manual update until the new core is running and the
// verification window is open. The returned channel receives the final reply.
func startVerifyWindow(t *testing.T, p config.Paths, d *daemon, newCfg string) chan *Response {
	t.Helper()
	if err := config.SaveRemote(p, "https://example.com/config.json"); err != nil {
		t.Fatal(err)
	}
	d.fetch = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		return []byte(newCfg), nil
	}
	reply := make(chan *Response, 1)
	d.startUpdate("update", reply)
	deadline := time.After(5 * time.Second)
	for d.pending == nil {
		select {
		case op := <-d.opCh:
			d.onOpDone(op)
		case r := <-reply:
			t.Fatalf("更新在进入验证窗口前就返回了: %+v", r)
		case <-deadline:
			t.Fatal("更新未进入验证窗口")
		}
	}
	return reply
}

func waitReply(t *testing.T, reply chan *Response) *Response {
	t.Helper()
	select {
	case r := <-reply:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("没有收到回复")
	}
	return nil
}

// A crash inside the configuration verification window must not just "roll
// back": the old configuration, the old core and the old takeover all have to
// come back, and the failure classes must be told apart.
func TestConfigVerifyCrashRestoresService(t *testing.T) {
	fastTimers(t)
	newCfg := strings.Replace(testConfig, `"level": "info"`, `"level": "warn"`, 1)

	setup := func(t *testing.T) (config.Paths, *daemon, *fakeDataPlane) {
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
		return p, d, dp
	}

	t.Run("回滚并恢复旧服务", func(t *testing.T) {
		p, d, dp := setup(t)
		reply := startVerifyWindow(t, p, d, newCfg)
		genAfterSwitch := d.st.Core.Generation
		appliesAfterSwitch := dp.applyCount()
		if _, err := os.Stat(p.ConfigBak); err != nil {
			t.Fatalf("切换前应备份旧配置: %v", err)
		}
		crashCore(t, d) // the new configuration did not survive the window
		res := waitReply(t, reply)
		if res.OK {
			t.Fatal("新配置下核心崩溃不得报告成功")
		}
		if res.Error == nil || res.Error.Stage != "config.verify" {
			t.Fatalf("必须标明已回滚并恢复: %+v", res.Error)
		}
		if !strings.Contains(res.Error.Cause, "已回滚并恢复旧服务") {
			t.Errorf("必须说明恢复结果: %s", res.Error.Cause)
		}
		// 1) the old configuration is back on disk
		got, err := os.ReadFile(p.Config)
		if err != nil || string(got) != testConfig {
			t.Errorf("config.json 必须回滚到旧内容: %v", err)
		}
		// 2) the core runs again, in a fresh generation
		if !d.sup.Running() {
			t.Fatal("回滚后必须重新启动核心")
		}
		if d.st.Core.Generation <= genAfterSwitch {
			t.Errorf("回滚后应启动新一代核心: %d -> %d", genAfterSwitch, d.st.Core.Generation)
		}
		// 3) the takeover is restored and verified
		if dp.applyCount() <= appliesAfterSwitch {
			t.Errorf("回滚后必须恢复接管: %d -> %d", appliesAfterSwitch, dp.applyCount())
		}
		if d.st.Network.State != "up" {
			t.Errorf("接管应已恢复: %s", d.st.Network.State)
		}
		if d.st.Config.LastError == nil || *d.st.Config.LastError == "" {
			t.Error("必须记录末次失败原因")
		}
	})

	t.Run("回滚失败需人工", func(t *testing.T) {
		p, d, dp := setup(t)
		reply := startVerifyWindow(t, p, d, newCfg)
		if err := os.Remove(p.ConfigBak); err != nil {
			t.Fatalf("无法删除备份: %v", err)
		}
		crashCore(t, d)
		res := waitReply(t, reply)
		if res.OK {
			t.Fatal("回滚失败时不得报告成功")
		}
		if res.Error == nil || res.Error.Stage != "config.rollback" {
			t.Fatalf("必须报告回滚失败阶段: %+v", res.Error)
		}
		if res.Error.Retryable {
			t.Error("回滚失败不可重试，必须交给人工")
		}
		if !strings.Contains(res.Error.Hint, "config.json.bak") {
			t.Errorf("必须指出人工恢复方式: %s", res.Error.Hint)
		}
		if d.sup.Running() {
			t.Error("回滚失败时不得凭空重启核心")
		}
		if dp.applyCount() == 0 {
			t.Error("接管仍应被尝试恢复")
		}
	})

	t.Run("接管恢复失败", func(t *testing.T) {
		p, d, dp := setup(t)
		reply := startVerifyWindow(t, p, d, newCfg)
		dp.setApplyErr(&netrules.Error{Stage: "apply", Kind: netrules.KindUnknown, Cause: "预检读取失败", Retryable: true})
		crashCore(t, d)
		res := waitReply(t, reply)
		if res.OK {
			t.Fatal("接管未恢复时不得报告成功")
		}
		if res.Error == nil || res.Error.Stage != "network" {
			t.Fatalf("必须报告接管恢复失败: %+v", res.Error)
		}
		if !strings.Contains(res.Error.Cause, "接管未恢复") {
			t.Errorf("必须说明接管状态: %s", res.Error.Cause)
		}
		if !d.sup.Running() {
			t.Error("旧配置下的核心应已恢复")
		}
		got, _ := os.ReadFile(p.Config)
		if string(got) != testConfig {
			t.Error("config.json 必须已回滚")
		}
	})

	t.Run("网络待核验", func(t *testing.T) {
		p, d, dp := setup(t)
		reply := startVerifyWindow(t, p, d, newCfg)
		// The core and the takeover come back, but the verified state stays a
		// residue: this is reported as "needs verification", not as success.
		dp.setStatusDetail("partial", "all", netrules.ProblemDamaged, []string{"4PRE 缺失"})
		crashCore(t, d)
		res := waitReply(t, reply)
		if res.OK {
			t.Fatal("接管未通过核验时不得报告成功")
		}
		if res.Error == nil || res.Error.Stage != "network.verify" {
			t.Fatalf("必须报告网络待核验: %+v", res.Error)
		}
		if !strings.Contains(res.Error.Cause, "网络状态待核验") {
			t.Errorf("必须说明核验未通过: %s", res.Error.Cause)
		}
		if !d.sup.Running() {
			t.Error("核心应已用旧配置恢复")
		}
		if d.st.Network.State != "partial" {
			t.Errorf("应记录真实网络状态: %s", d.st.Network.State)
		}
	})

	t.Run("核心恢复失败", func(t *testing.T) {
		p, d, _ := setup(t)
		reply := startVerifyWindow(t, p, d, newCfg)
		d.checkCore = func(path string, opts core.Options) (*core.Info, error) {
			return nil, &core.CheckError{Stage: "core.inspect", Cause: "核心不存在", Permanent: true, Hint: "手动放回核心"}
		}
		crashCore(t, d)
		res := waitReply(t, reply)
		if res.OK {
			t.Fatal("核心恢复失败时不得报告成功")
		}
		if res.Error == nil || res.Error.Stage != "core.restart" {
			t.Fatalf("必须报告核心恢复失败: %+v", res.Error)
		}
		if !strings.Contains(res.Error.Cause, "配置已回滚但核心恢复失败") {
			t.Errorf("必须说明“配置已回滚但服务未恢复”: %s", res.Error.Cause)
		}
		if d.sup.Running() {
			t.Error("核心不应在失败后仍在运行")
		}
		got, _ := os.ReadFile(p.Config)
		if string(got) != testConfig {
			t.Error("配置仍应回滚")
		}
	})
}

// A manual update must not move the daily-update anchor, and the anchor only
// advances on the timer expiry, anchored on the previous deadline.
func TestManualUpdateDoesNotShiftDailyAnchor(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, false, dp)
	anchor := time.Now().Add(5 * time.Hour).Truncate(time.Second)
	d.nextUpdateAt = anchor

	newCfg := strings.Replace(testConfig, `"level": "info"`, `"level": "debug"`, 1)
	if err := config.SaveRemote(p, "https://example.com/config.json"); err != nil {
		t.Fatal(err)
	}
	d.fetch = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		return []byte(newCfg), nil
	}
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
			t.Fatal("手动更新未在限时内完成")
		}
	}
	if !res.OK {
		t.Fatalf("手动更新应成功: %+v", res.Error)
	}
	if !d.nextUpdateAt.Equal(anchor) {
		t.Errorf("手动更新不得移动自动更新锚点: %v -> %v", anchor, d.nextUpdateAt)
	}

	// Only the timer expiry advances it, and it is anchored on the previous
	// deadline so the daily time cannot drift with the duration of an update.
	d.st.Desired.AutoUpdate = true
	d.st.Desired.Running = true
	due := time.Now().Add(-time.Minute).Truncate(time.Second)
	d.nextUpdateAt = due
	d.onTimer()
	want := due.Add(24 * time.Hour)
	if !d.nextUpdateAt.Equal(want) {
		t.Errorf("自动更新到期应按上一次截止时间前移一个间隔: %v -> %v", want, d.nextUpdateAt)
	}
	drainLoop(t, d, func() bool { return !d.updating }, 5*time.Second)
	if !d.nextUpdateAt.Equal(want) {
		t.Errorf("下载完成不得再次移动锚点: %v -> %v", want, d.nextUpdateAt)
	}
}
