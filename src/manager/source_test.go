package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/store"
)

const (
	sourceLinkA = "https://a.example.com/config.json"
	sourceLinkB = "https://b.example.com/sub?token=secret-token-value"
)

// variantConfig returns testConfig with one distinguishable field changed.
func variantConfig(level string) string {
	return strings.Replace(testConfig, `"level": "info"`, `"level": "`+level+`"`, 1)
}

// An old state document (no source_version at all) still verifies, the field is
// omitted while it is 0, and a negative value is clamped instead of trusted.
func TestSourceVersionStateCompatibility(t *testing.T) {
	p := testPaths(t)
	st := store.Default()
	saved, err := store.Save(p.State, st)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p.State)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "source_version") {
		t.Fatalf("来源号为 0 时不得写入状态文件（旧校验和必须仍然成立）: %s", data)
	}
	if saved.Config.SourceVersion != 0 {
		t.Fatalf("默认来源号应为 0: %d", saved.Config.SourceVersion)
	}
	old, err := store.Unmarshal(data)
	if err != nil {
		t.Fatalf("旧状态文档必须仍可读取: %v", err)
	}
	if old.Config.SourceVersion != 0 {
		t.Errorf("旧文档缺失字段应视为 0: %d", old.Config.SourceVersion)
	}
	// A real version round-trips through the digest.
	st.Config.SourceVersion = 7
	if _, err := store.Save(p.State, st); err != nil {
		t.Fatal(err)
	}
	if got := readState(t, p).Config.SourceVersion; got != 7 {
		t.Errorf("来源号必须持久化: %d", got)
	}
	// Negative input cannot come from a manager: it is clamped, never trusted.
	bad := store.Default()
	bad.Config.SourceVersion = -5
	if out, err := bad.Marshal(); err != nil {
		t.Fatal(err)
	} else if strings.Contains(string(out), "source_version") {
		t.Errorf("负来源号必须被归一化为 0: %s", out)
	}
}

// Saving a different link advances the source version; saving the same link
// again does not. The version is public, the link never is.
func TestSourceSaveURLTracksVersion(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)

	res := d.cmdSaveURL([]string{b64url(sourceLinkA)})
	if !res.OK {
		t.Fatalf("保存链接 A 应成功: %+v", res.Error)
	}
	if !strings.Contains(res.Output, "source.version=1") {
		t.Errorf("应输出来源号 1: %q", res.Output)
	}
	if st := readState(t, p); st.Config.SourceVersion != 1 || !st.Config.SourceSaved {
		t.Fatalf("状态应记录来源号 1: %+v", st.Config)
	}
	if got := config.Remote(p); got != sourceLinkA {
		t.Fatalf("链接 A 未保存: %q", got)
	}

	// Same link: the source did not change, so the version stays.
	res = d.cmdSaveURL([]string{b64url(sourceLinkA)})
	if !res.OK || !strings.Contains(res.Output, "source.version=1") {
		t.Fatalf("重复保存同一链接不得推进来源号: %+v %q", res.Error, res.Output)
	}

	res = d.cmdSaveURL([]string{b64url(sourceLinkB)})
	if !res.OK || !strings.Contains(res.Output, "source.version=2") {
		t.Fatalf("保存另一个链接应推进来源号: %+v %q", res.Error, res.Output)
	}
	if st := readState(t, p); st.Config.SourceVersion != 2 {
		t.Errorf("磁盘来源号应为 2: %d", st.Config.SourceVersion)
	}

	// A→B→A: the version keeps moving, so an old A download cannot become
	// valid again.
	res = d.cmdSaveURL([]string{b64url(sourceLinkA)})
	if !res.OK || !strings.Contains(res.Output, "source.version=3") {
		t.Fatalf("保存回 A 应继续推进来源号: %+v %q", res.Error, res.Output)
	}

	// The link itself (and its token) never appears in a reply or a log line.
	logs, _ := NewLogger(p.LogsDir).Tail("service", "", 50)
	joined := strings.Join(logs, "\n") + res.Output
	for _, secret := range []string{"secret-token-value", "b.example.com/sub", "/config.json"} {
		if strings.Contains(joined, secret) {
			t.Errorf("回复与日志不得包含完整链接（%q）: %s", secret, joined)
		}
	}
	if !strings.Contains(joined, "https://b.example.com/…") {
		t.Errorf("日志应保留脱敏后的 host: %s", joined)
	}
	// An invalid link is refused without touching anything.
	before := readState(t, p)
	res = d.cmdSaveURL([]string{b64url("http://plain.example.com/config.json")})
	if res.OK || res.Error == nil || res.Error.Stage != "config.save" {
		t.Fatalf("非 HTTPS 链接必须被拒绝: %+v", res)
	}
	if got := readState(t, p); got.Config.SourceVersion != before.Config.SourceVersion || got.Revision != before.Revision {
		t.Errorf("被拒绝的链接不得改动状态: %+v", got.Config)
	}
}

// A save-url whose state write fails must leave the previous link and the
// previous source version in place: nothing of the failed save sticks.
func TestSourceSaveURLRollsBackOnStateFailure(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)
	if res := d.cmdSaveURL([]string{b64url(sourceLinkA)}); !res.OK {
		t.Fatalf("保存链接 A 应成功: %+v", res.Error)
	}
	orig := persistState
	persistState = func(*daemon) error { return errors.New("模拟写入失败") }
	t.Cleanup(func() { persistState = orig })
	// cmdSaveURL commits through d.persist: break the state document the way a
	// full disk would. A state path that is a directory cannot be replaced
	// atomically, so the write fails after the link file was already replaced.
	if err := os.Remove(p.State); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p.State, 0o700); err != nil {
		t.Fatal(err)
	}
	res := d.cmdSaveURL([]string{b64url(sourceLinkB)})
	if res.OK {
		t.Fatal("状态写入失败时不得报告保存成功")
	}
	if res.Error == nil || res.Error.Stage != "state.write" {
		t.Fatalf("必须报告状态写入失败: %+v", res.Error)
	}
	if !strings.Contains(res.Error.Cause, "已恢复原远程链接") {
		t.Errorf("必须说明链接已回滚: %s", res.Error.Cause)
	}
	if got := config.Remote(p); got != sourceLinkA {
		t.Fatalf("失败的保存必须恢复原链接: %q", got)
	}
	if d.st.Config.SourceVersion != 1 {
		t.Errorf("内存来源号不得推进: %d", d.st.Config.SourceVersion)
	}
	if d.st.Config.SourceSaved != true {
		t.Error("内存 SourceSaved 必须恢复为原值")
	}
	if strings.Contains(res.Output+res.Error.Cause, "secret-token-value") {
		t.Error("错误信息不得包含链接凭据")
	}
}

// Online A→B: a link saved while the download is in flight cancels the task at
// once and its late result commits nothing - no config, no backup, no error
// record, no timestamps.
func TestSourceOnlineUpdateDiscardedAfterLinkSaved(t *testing.T) {
	p := testPaths(t)
	writeTestConfig(t, p)
	d := newTestDaemon(t, p, false)
	if res := d.cmdSaveURL([]string{b64url(sourceLinkA)}); !res.OK {
		t.Fatalf("保存链接 A 应成功: %+v", res.Error)
	}
	genBefore := d.st.Config.Generation
	updatedBefore := d.st.Config.UpdatedAt

	gate := make(chan struct{})
	d.fetch = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		<-gate
		return []byte(variantConfig("debug")), nil
	}
	reply := make(chan *Response, 1)
	d.startUpdate("update", reply)
	if !d.updating {
		t.Fatal("应进入单飞下载")
	}
	// The user saves a different link while A is still downloading.
	saved := d.cmdSaveURL([]string{b64url(sourceLinkB)})
	if !saved.OK {
		t.Fatalf("保存链接 B 应成功: %+v", saved.Error)
	}
	if !strings.Contains(saved.Output, "cancelled_updates=1") {
		t.Errorf("应报告被作废的下载: %q", saved.Output)
	}
	select {
	case r := <-reply:
		if r.OK {
			t.Fatal("被作废的更新不得报告成功")
		}
		if r.Error == nil || r.Error.Stage != "config.source" {
			t.Fatalf("必须说明更新因来源变更作废: %+v", r.Error)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("被作废的更新应立即回复调用方")
	}
	// Release the download; the late result must be dropped entirely.
	close(gate)
	drainLoop(t, d, func() bool { return !d.updating && len(d.opCh) == 0 }, 3*time.Second)
	// Drain once more in case the result lands after the first pass.
	for i := 0; i < 20 && len(d.opCh) > 0; i++ {
		d.onOpDone(<-d.opCh)
	}

	if d.updating {
		t.Error("单飞标志应已释放")
	}
	if got, _ := os.ReadFile(p.Config); string(got) != testConfig {
		t.Errorf("配置不得被来源 A 的旧结果覆盖: %q", got)
	}
	if _, err := os.Stat(p.ConfigNew); !os.IsNotExist(err) {
		t.Error("旧结果不得写 config.json.new")
	}
	if _, err := os.Stat(p.ConfigBak); !os.IsNotExist(err) {
		t.Error("旧结果不得写配置备份")
	}
	if d.st.Config.Generation != genBefore || d.st.Config.UpdatedAt != updatedBefore {
		t.Errorf("配置代次与更新时间不得变化: %d/%d -> %d/%d", genBefore, updatedBefore, d.st.Config.Generation, d.st.Config.UpdatedAt)
	}
	if d.st.Config.LastError != nil {
		t.Errorf("旧结果不得写入错误记录: %v", *d.st.Config.LastError)
	}
	if st := readState(t, p); st.Config.Generation != genBefore || st.Config.LastError != nil || st.Config.SourceVersion != 2 {
		t.Errorf("磁盘状态应只记录来源号推进: %+v", st.Config)
	}
}

// The other order of the same race: the download already finished and its result
// is queued, but the loop has not applied it yet when the new link is saved. The
// queued result must be dropped as well.
func TestSourceOnlineStaleResultQueuedBeforeSaveURL(t *testing.T) {
	p := testPaths(t)
	writeTestConfig(t, p)
	d := newTestDaemon(t, p, false)
	if res := d.cmdSaveURL([]string{b64url(sourceLinkA)}); !res.OK {
		t.Fatalf("保存链接 A 应成功: %+v", res.Error)
	}
	d.fetch = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		return []byte(variantConfig("debug")), nil
	}
	reply := make(chan *Response, 1)
	d.startUpdate("update", reply)
	deadline := time.Now().Add(3 * time.Second)
	for len(d.opCh) == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if len(d.opCh) == 0 {
		t.Fatal("下载结果未进入事件循环队列")
	}
	// The result is waiting in the queue: save B before it is applied.
	saved := d.cmdSaveURL([]string{b64url(sourceLinkB)})
	if !saved.OK {
		t.Fatalf("保存链接 B 应成功: %+v", saved.Error)
	}
	select {
	case r := <-reply:
		if r.OK || r.Error == nil || r.Error.Stage != "config.source" {
			t.Fatalf("排队中的旧结果必须作废: %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("被作废的更新应立即回复调用方")
	}
	for len(d.opCh) > 0 {
		d.onOpDone(<-d.opCh)
	}
	if got, _ := os.ReadFile(p.Config); string(got) != testConfig {
		t.Errorf("排队中的旧结果不得写入配置: %q", got)
	}
	if _, err := os.Stat(p.ConfigNew); !os.IsNotExist(err) {
		t.Error("排队中的旧结果不得写 config.json.new")
	}
	if d.st.Config.Generation != 0 || d.st.Config.UpdatedAt != 0 || d.st.Config.LastError != nil {
		t.Errorf("排队中的旧结果不得改状态: %+v", d.st.Config)
	}
	if d.updating {
		t.Error("单飞标志应已释放")
	}
}

// The version - not the link text - is what invalidates a task, so A→B→A still
// discards the old A download, and a download published from the previous
// source cannot commit even when it fails.
func TestSourceOnlineUpdateDiscardedByVersion(t *testing.T) {
	p := testPaths(t)
	writeTestConfig(t, p)
	d := newTestDaemon(t, p, false)
	if res := d.cmdSaveURL([]string{b64url(sourceLinkA)}); !res.OK {
		t.Fatalf("保存链接 A 应成功: %+v", res.Error)
	}
	// A→B→A done behind the daemon's back: the link is A again, but the source
	// version moved on while the download was running. The task is never
	// cancelled, so the commit path itself has to notice.
	gate := make(chan struct{})
	d.fetch = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		<-gate
		return []byte(variantConfig("warn")), nil
	}
	reply := make(chan *Response, 1)
	d.startUpdate("update", reply)
	if !d.updating {
		t.Fatal("应进入单飞下载")
	}
	d.st.Config.SourceVersion = 3
	if err := d.persist(); err != nil {
		t.Fatal(err)
	}
	close(gate)
	var res *Response
	deadline := time.After(3 * time.Second)
	for res == nil {
		select {
		case op := <-d.opCh:
			d.onOpDone(op)
		case r := <-reply:
			res = r
		case <-deadline:
			t.Fatal("更新未在限时内完成")
		}
	}
	if res.OK {
		t.Fatal("来源号已变化，旧结果不得提交成功")
	}
	if res.Error == nil || res.Error.Stage != "config.source" {
		t.Fatalf("必须说明结果已作废: %+v", res.Error)
	}
	if !strings.Contains(res.Output, "update=discarded") {
		t.Errorf("输出应标明结果被丢弃: %q", res.Output)
	}
	if got, _ := os.ReadFile(p.Config); string(got) != testConfig {
		t.Errorf("配置不得被覆盖: %q", got)
	}
	if _, err := os.Stat(p.ConfigNew); !os.IsNotExist(err) {
		t.Error("过期结果不得写 config.json.new")
	}
	if d.st.Config.Generation != 0 || d.st.Config.UpdatedAt != 0 || d.st.Config.LastError != nil {
		t.Errorf("过期结果不得推进代次、刷新时间或写错误: %+v", d.st.Config)
	}
	if d.updating {
		t.Error("过期结果的单飞标志必须释放")
	}

	// Same guard for a *failing* stale result: the error record stays untouched.
	gate2 := make(chan struct{})
	d.fetch = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		<-gate2
		return nil, errors.New("模拟下载失败")
	}
	reply2 := make(chan *Response, 1)
	d.startUpdate("update", reply2)
	d.st.Config.SourceVersion = 4
	if err := d.persist(); err != nil {
		t.Fatal(err)
	}
	close(gate2)
	res = nil
	deadline = time.After(3 * time.Second)
	for res == nil {
		select {
		case op := <-d.opCh:
			d.onOpDone(op)
		case r := <-reply2:
			res = r
		case <-deadline:
			t.Fatal("下载失败结果未在限时内回传")
		}
	}
	if res.OK || res.Error == nil || res.Error.Stage != "config.source" {
		t.Fatalf("过期的失败结果也应作废: %+v", res.Error)
	}
	if d.st.Config.LastError != nil {
		t.Errorf("过期的失败结果不得写入错误记录: %v", *d.st.Config.LastError)
	}
	if st := readState(t, p); st.Config.LastError != nil {
		t.Errorf("磁盘也不得记录过期错误: %v", *st.Config.LastError)
	}
}

// Offline save-url keeps the version monotonic (A→B→A) and rolls the link back
// when the state document cannot be written.
func TestSourceOfflineSaveURLVersionAndRollback(t *testing.T) {
	p := testPaths(t)
	code, out := capture(t, func() int { return runAt(p, []string{"save-url", b64url(sourceLinkA)}) })
	if code != 0 || !strings.Contains(out, "source.version=1") {
		t.Fatalf("离线保存 A 应成功: code=%d %q", code, out)
	}
	if st := readState(t, p); st.Config.SourceVersion != 1 || !st.Config.SourceSaved {
		t.Fatalf("状态应记录来源号 1: %+v", st.Config)
	}
	code, out = capture(t, func() int { return runAt(p, []string{"save-url", b64url(sourceLinkA)}) })
	if code != 0 || !strings.Contains(out, "source.version=1") {
		t.Fatalf("重复保存同一链接不得推进来源号: code=%d %q", code, out)
	}
	code, out = capture(t, func() int { return runAt(p, []string{"save-url", b64url(sourceLinkB)}) })
	if code != 0 || !strings.Contains(out, "source.version=2") {
		t.Fatalf("离线保存 B 应推进来源号: code=%d %q", code, out)
	}
	code, out = capture(t, func() int { return runAt(p, []string{"save-url", b64url(sourceLinkA)}) })
	if code != 0 || !strings.Contains(out, "source.version=3") {
		t.Fatalf("离线保存回 A 应继续推进来源号: code=%d %q", code, out)
	}
	if strings.Contains(out, "secret-token-value") {
		t.Errorf("输出不得包含链接凭据: %q", out)
	}

	// A state document that cannot be written must roll the link back.
	if _, err := os.CreateTemp("/sys", ".nakedsb-probe"); err == nil {
		t.Skip("此环境 /sys 可写，无法模拟状态落盘失败")
	}
	p2 := testPaths(t)
	if code, out := capture(t, func() int { return runAt(p2, []string{"save-url", b64url(sourceLinkA)}) }); code != 0 {
		t.Fatalf("离线保存 A 应成功: %q", out)
	}
	// Point the state document at an unwritable location: the link is written
	// first, the state commit then fails.
	p2.State = "/sys/nakedsb-test-state.json"
	code, out = capture(t, func() int { return runAt(p2, []string{"save-url", b64url(sourceLinkB)}) })
	if code == 0 {
		t.Fatalf("状态无法写入时不得报告保存成功: %q", out)
	}
	if !strings.Contains(out, "stage=state.write") || !strings.Contains(out, "已恢复原远程链接") {
		t.Errorf("必须报告状态写入失败并说明已回滚链接: %q", out)
	}
	if got := config.Remote(p2); got != sourceLinkA {
		t.Fatalf("失败的离线保存必须恢复原链接: %q", got)
	}
	if strings.Contains(out, "secret-token-value") {
		t.Errorf("错误输出不得包含链接凭据: %q", out)
	}
}

// Offline update reads the link and downloads outside the lock: when a save-url
// runs in that window, the result is discarded after the lock is taken and
// nothing at all is written.
func TestSourceOfflineUpdateDiscardedWhenLinkSavedDuringDownload(t *testing.T) {
	p := testPaths(t)
	writeTestConfig(t, p)
	if code, out := capture(t, func() int { return runAt(p, []string{"save-url", b64url(sourceLinkA)}) }); code != 0 {
		t.Fatalf("离线保存 A 应成功: %q", out)
	}
	before := readState(t, p)
	orig := downloadConfig
	t.Cleanup(func() { downloadConfig = orig })
	downloadConfig = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		if link != sourceLinkA {
			t.Errorf("下载应使用保存的链接 A: %q", link)
		}
		// Another client saves a new link while this download is running.
		if code, out := capture(t, func() int { return runAt(p, []string{"save-url", b64url(sourceLinkB)}) }); code != 0 {
			t.Errorf("并发保存链接 B 应成功: %q", out)
		}
		return []byte(variantConfig("error")), nil
	}
	code, out := capture(t, func() int { return runLocal(p, "update", nil, false) })
	if code == 0 {
		t.Fatalf("来源已变更时离线更新不得成功: %q", out)
	}
	if !strings.Contains(out, "stage=config.source") {
		t.Errorf("必须说明结果因来源变更作废: %q", out)
	}
	if got, _ := os.ReadFile(p.Config); string(got) != testConfig {
		t.Errorf("配置不得被旧下载覆盖: %q", got)
	}
	if _, err := os.Stat(p.ConfigNew); !os.IsNotExist(err) {
		t.Error("过期结果不得残留 config.json.new")
	}
	if _, err := os.Stat(p.ConfigBak); !os.IsNotExist(err) {
		t.Error("过期结果不得写配置备份")
	}
	if _, err := os.Stat(p.Effective); !os.IsNotExist(err) {
		t.Error("过期结果不得生成运行配置")
	}
	after := readState(t, p)
	if after.Config.Generation != before.Config.Generation || after.Config.UpdatedAt != before.Config.UpdatedAt {
		t.Errorf("过期结果不得推进代次或刷新时间: %+v -> %+v", before.Config, after.Config)
	}
	if after.Config.LastError != nil {
		t.Errorf("过期结果不得写入错误记录: %v", *after.Config.LastError)
	}
	if after.Config.SourceVersion != 2 {
		t.Errorf("只应记录并发保存推进的来源号: %d", after.Config.SourceVersion)
	}
}

// Two offline updates of the same source: the second one takes the lock after
// the first committed, sees the configuration generation moved and refuses to
// overwrite anything.
func TestSourceOfflineUpdateDiscardedWhenSameSourceCommittedConcurrently(t *testing.T) {
	p := testPaths(t)
	writeTestConfig(t, p)
	if code, out := capture(t, func() int { return runAt(p, []string{"save-url", b64url(sourceLinkA)}) }); code != 0 {
		t.Fatalf("离线保存 A 应成功: %q", out)
	}
	inner := variantConfig("warn") // committed by the concurrent update
	outer := variantConfig("error")
	orig := downloadConfig
	t.Cleanup(func() { downloadConfig = orig })
	var outerDownload func(ctx context.Context, link string, limit int64) ([]byte, error)
	outerDownload = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		// A second update of the *same* link completes while this one downloads.
		downloadConfig = func(context.Context, string, int64) ([]byte, error) { return []byte(inner), nil }
		if code, out := capture(t, func() int { return runLocal(p, "update", nil, false) }); code != 0 {
			t.Fatalf("并发离线更新应成功: %q", out)
		}
		downloadConfig = outerDownload
		return []byte(outer), nil
	}
	downloadConfig = outerDownload

	code, out := capture(t, func() int { return runLocal(p, "update", nil, false) })
	if code == 0 {
		t.Fatalf("同源并发下后到的结果不得再次提交: %q", out)
	}
	if !strings.Contains(out, "stage=config.source") {
		t.Errorf("必须说明配置代次已变化: %q", out)
	}
	if got, _ := os.ReadFile(p.Config); string(got) != inner {
		t.Errorf("配置应保持先提交那份: %q", got)
	}
	if data, _ := os.ReadFile(p.ConfigBak); string(data) != testConfig {
		t.Errorf("配置备份不得被后到的任务改写: %q", data)
	}
	st := readState(t, p)
	if st.Config.Generation != 1 {
		t.Errorf("配置代次只应推进一次: %d", st.Config.Generation)
	}
	if st.Config.LastError != nil {
		t.Errorf("过期结果不得写入错误记录: %v", *st.Config.LastError)
	}
}
