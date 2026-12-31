package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

// withFakePackages installs a stand-in package service for the main user so
// admission never touches /system/bin/cmd.
func withFakePackages(t *testing.T) {
	t.Helper()
	orig := packagesRunner
	t.Cleanup(func() { packagesRunner = orig })
	packagesRunner = func(ctx context.Context, user int) ([]byte, error) {
		if user != 0 {
			return nil, &packageError{Stage: "packages.read", Cause: "模拟：无此用户"}
		}
		return []byte("package:com.example.app uid:10234\npackage:com.other.app uid:10500\n"), nil
	}
}

const appOneJSON = `[{"package":"com.example.app","uid":10234,"user":0}]`

// Offline: exclude scope is stored, scope-apps carries the mode and the empty
// list collapses to the safe default.
func TestOfflineExcludeScopeAndScopeAppsMode(t *testing.T) {
	p := testPaths(t)
	withFakePackages(t)

	// exclude without a saved application list must be refused with a hint.
	code, out := capture(t, func() int { return runAt(p, []string{"scope", "exclude"}) })
	if code == 0 {
		t.Fatalf("没有条目时 scope exclude 必须被拒绝: %s", out)
	}
	if !strings.Contains(out, "尚未保存要排除的应用") {
		t.Errorf("拒绝原因应提示先选择应用: %q", out)
	}

	// scope-apps ... exclude stores the list as the exclusion list.
	code, out = capture(t, func() int { return runAt(p, []string{"scope-apps", b64url(appOneJSON), "exclude"}) })
	if code != 0 {
		t.Fatalf("scope-apps exclude 失败: %s", out)
	}
	for _, want := range []string{"scope=exclude", "apps=1", "uids=10234", "daemon=not_running"} {
		if !strings.Contains(out, want) {
			t.Errorf("输出缺少 %q: %q", want, out)
		}
	}
	st := readState(t, p)
	if st.Desired.Scope != "exclude" || len(st.Desired.UIDs) != 1 || st.Desired.UIDs[0] != 10234 || len(st.UIDEntries) != 1 {
		t.Fatalf("排除范围未正确落盘: %+v entries=%d", st.Desired, len(st.UIDEntries))
	}

	// scope exclude now works from the saved entries.
	code, out = capture(t, func() int { return runAt(p, []string{"scope", "exclude"}) })
	if code != 0 || !strings.Contains(out, "scope=exclude") {
		t.Fatalf("scope exclude 应成功: %s", out)
	}
	// The same entries still serve uid scope.
	code, out = capture(t, func() int { return runAt(p, []string{"scope", "uid-list"}) })
	if code != 0 || !strings.Contains(out, "scope=uid") {
		t.Fatalf("scope uid-list 应成功: %s", out)
	}
	if st := readState(t, p); st.Desired.Scope != "uid" || len(st.Desired.UIDs) != 1 {
		t.Fatalf("uid 范围未落盘: %+v", st.Desired)
	}

	// An empty exclusion list means "exclude nothing" → take over everything.
	code, out = capture(t, func() int { return runAt(p, []string{"scope-apps", b64url(`[]`), "exclude"}) })
	if code != 0 || !strings.Contains(out, "scope=all") {
		t.Fatalf("空排除列表应收敛为 all: %s", out)
	}
	if st := readState(t, p); st.Desired.Scope != "all" || len(st.Desired.UIDs) != 0 || len(st.UIDEntries) != 0 {
		t.Fatalf("空排除列表状态不符: %+v", st.Desired)
	}
	// An empty uid list keeps the old behaviour: off.
	code, out = capture(t, func() int { return runAt(p, []string{"scope-apps", b64url(`[]`)}) })
	if code != 0 || !strings.Contains(out, "scope=off") {
		t.Fatalf("空 uid 列表应收敛为 off: %s", out)
	}

	// Only uid and exclude are accepted as a mode.
	code, out = capture(t, func() int { return runAt(p, []string{"scope-apps", b64url(appOneJSON), "everything"}) })
	if code == 0 || !strings.Contains(out, "uid 或 exclude") {
		t.Fatalf("非法模式必须被拒绝: %s", out)
	}
	// No mode at all keeps the old default (uid).
	code, out = capture(t, func() int { return runAt(p, []string{"scope-apps", b64url(appOneJSON)}) })
	if code != 0 || !strings.Contains(out, "scope=uid") {
		t.Fatalf("缺省模式应保持 uid: %s", out)
	}
}

// The exclusion list is admitted exactly like a takeover list: an app that does
// not exist on the device is refused and nothing is written.
func TestOfflineExcludeScopeStillValidatesPackages(t *testing.T) {
	p := testPaths(t)
	withFakePackages(t)
	// com.missing.app is not in the fake listing.
	code, out := capture(t, func() int {
		return runAt(p, []string{"scope-apps", b64url(`[{"package":"com.missing.app","uid":10999,"user":0}]`), "exclude"})
	})
	if code == 0 {
		t.Fatalf("未安装的应用必须被拒绝: %s", out)
	}
	if !strings.Contains(out, "packages.missing") {
		t.Errorf("应报包归属错误: %q", out)
	}
	if st := readState(t, p); st.Desired.Scope == "exclude" && len(st.UIDEntries) > 0 {
		t.Fatalf("被拒绝的列表不得落盘: %+v", st.Desired)
	}
}

// offline tether write: persisted, no daemon, no rules.
func TestOfflineTetherPersistsAndOldStateStillLoads(t *testing.T) {
	p := testPaths(t)
	// A v0.2.7 document: no tether field at all (the saving code omits it while
	// the switch is off, which is exactly the old byte layout).
	st := store.Default()
	st.Desired.Scope = "uid"
	st.Desired.UIDs = []int{10001}
	st.Desired.Running = false
	if _, err := store.Save(p.State, st); err != nil {
		t.Fatal(err)
	}
	data := mustRead(t, p.State)
	if strings.Contains(string(data), "tether") {
		t.Fatalf("默认状态不应写出 tether 字段: %s", data)
	}
	code, out := capture(t, func() int { return runAt(p, []string{"status"}) })
	if code != 0 || !strings.Contains(out, "desired.tether=false") || !strings.Contains(out, "desired.scope=uid") {
		t.Fatalf("旧状态应能读出 desired.tether=false: %s", out)
	}

	code, out = capture(t, func() int { return runAt(p, []string{"tether", "on"}) })
	if code != 0 {
		t.Fatalf("离线 tether on 失败: %s", out)
	}
	if !strings.Contains(out, "tether=true") || !strings.Contains(out, "daemon=not_running") {
		t.Errorf("离线输出不符: %q", out)
	}
	if got := readState(t, p); !got.Desired.Tether || got.Desired.Scope != "uid" {
		t.Fatalf("tether 未落盘或改写了范围: %+v", got.Desired)
	}
	code, out = capture(t, func() int { return runAt(p, []string{"tether", "off"}) })
	if code != 0 || !strings.Contains(out, "tether=false") {
		t.Fatalf("离线 tether off 失败: %s", out)
	}
	if got := readState(t, p); got.Desired.Tether {
		t.Fatal("tether off 未落盘")
	}
	if code, out = capture(t, func() int { return runAt(p, []string{"tether", "maybe"}) }); code == 0 {
		t.Fatalf("非法参数必须被拒绝: %s", out)
	}
}

// Online: an exclusion list is applied to the data plane with the exclude kind,
// and the takeover verdict compares against it.
func TestDaemonScopeAppsExcludeAppliesToDataPlane(t *testing.T) {
	p := testPaths(t)
	withFakePackages(t)
	writeTestConfig(t, p)
	d := newTestDaemon(t, p, true)
	if err := rebuildEffectiveAt(p, false, nil, true); err != nil {
		t.Fatalf("rebuildEffectiveAt: %v", err)
	}
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	defer d.shutdownCore(core.ReasonDaemonExit)
	dp := d.nr.(*fakeDataPlane)
	dp.setStatus("up", "exclude:10234")

	resp := d.cmdScopeApps([]string{b64url(appOneJSON), "exclude"})
	if !resp.OK {
		t.Fatalf("在线 scope-apps exclude 失败: %+v", resp.Error)
	}
	if !strings.Contains(resp.Output, "scope=exclude") || !strings.Contains(resp.Output, "uids=10234") {
		t.Errorf("输出不符: %q", resp.Output)
	}
	scopes := dp.scopes()
	if len(scopes) == 0 {
		t.Fatal("运行中应以 exclude 范围重应用接管")
	}
	last := scopes[len(scopes)-1]
	if last.Kind != netrules.ScopeExclude || len(last.UIDs) != 1 || last.UIDs[0] != 10234 {
		t.Fatalf("传给数据平面的范围不符: %+v", last)
	}
	if st := readState(t, p); st.Desired.Scope != "exclude" || st.Network.State != "up" {
		t.Fatalf("状态不符: %+v / %s", st.Desired, st.Network.State)
	}
}

// scopeMatches must accept an exclude takeover (with or without the repeated
// UID list) and reject a different list.
func TestScopeMatchesHandlesExclude(t *testing.T) {
	des := store.Desired{Scope: "exclude", UIDs: []int{10001, 10234}}
	if !scopeMatches("exclude:10001,10234", des) {
		t.Error("exclude:uid 列表应匹配")
	}
	for _, bad := range []string{"all", "uid:10001,10234", "exclude:10001", "exclude", "off", ""} {
		if scopeMatches(bad, des) {
			t.Errorf("%q 不应匹配 exclude 范围", bad)
		}
	}
	if !scopeMatches("uid:10001,10234", store.Desired{Scope: "uid", UIDs: []int{10234, 10001}}) {
		t.Error("uid 列表应忽略顺序")
	}
	if !scopeMatches("off", store.Desired{Scope: "off"}) || !scopeMatches("", store.Desired{Scope: "off"}) {
		t.Error("off 应接受空范围或 off")
	}
}

// Status reflects exclude and tether, and health follows the real verdict.
func TestDescribeCarriesExcludeScopeAndTether(t *testing.T) {
	p := testPaths(t)
	st := store.Default()
	st.Desired.Running = true
	st.Desired.Scope = "exclude"
	st.Desired.UIDs = []int{10001}
	st.Desired.Tether = true

	doc := describe(p, st, true, 123, &netrules.Status{State: "up", Scope: "exclude:10001"})
	if doc.Desired.Scope != "exclude" || !doc.Desired.Tether || doc.Desired.UIDs[0] != 10001 {
		t.Fatalf("状态文档未带 exclude / tether: %+v", doc.Desired)
	}
	if doc.Health != "ok" {
		t.Fatalf("正确的 exclude 接管应判为 ok，实际 %s %+v", doc.Health, doc.Error)
	}
	if !strings.Contains(statusText(doc), "desired.tether=true") {
		t.Error("文本输出应包含 desired.tether")
	}
	data, err := marshalJSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"tether": true`) || !strings.Contains(string(data), `"scope": "exclude"`) {
		t.Fatalf("JSON 缺少 tether / exclude: %s", data)
	}

	// A different exclusion list is not the desired takeover.
	bad := describe(p, st, true, 123, &netrules.Status{State: "up", Scope: "exclude:10002"})
	if bad.Health != "degraded" || bad.Error == nil {
		t.Fatalf("范围不符必须判为 degraded: %s %+v", bad.Health, bad.Error)
	}
	if !strings.Contains(strings.Join(bad.Error.Detail, ";"), "实际范围") {
		t.Errorf("应说明实际范围不符: %+v", bad.Error.Detail)
	}
}

// Online tether: a running service re-applies the takeover, an unchanged switch
// does nothing and a failed state write rolls the in-memory setting back.
func TestDaemonTetherReappliesAndRollsBackOnWriteFailure(t *testing.T) {
	p := testPaths(t)
	withFakePackages(t)
	writeTestConfig(t, p)
	d := newTestDaemon(t, p, true)
	if err := rebuildEffectiveAt(p, false, nil, true); err != nil {
		t.Fatalf("rebuildEffectiveAt: %v", err)
	}
	d.st.Desired.Running = true
	d.st.Desired.Scope = "exclude"
	d.st.Desired.UIDs = []int{10234}
	d.st.UIDEntries = []store.UIDEntry{{Package: "com.example.app", UID: 10234, User: 0}}
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	defer d.shutdownCore(core.ReasonDaemonExit)
	dp := d.nr.(*fakeDataPlane)
	dp.setStatus("up", "exclude:10234")

	resp := d.cmdTether([]string{"on"})
	if !resp.OK {
		t.Fatalf("tether on 失败: %+v", resp.Error)
	}
	if !strings.Contains(resp.Output, "tether=true") || !strings.Contains(resp.Output, "applied=true") {
		t.Errorf("运行中切换应重应用: %q", resp.Output)
	}
	if dp.applyCount() == 0 {
		t.Fatal("运行中切换 tether 应重应用网络")
	}
	if got := readState(t, p); !got.Desired.Tether {
		t.Fatal("tether 未落盘")
	}

	// Same value again: no extra apply.
	before := dp.applyCount()
	resp = d.cmdTether([]string{"on"})
	if !resp.OK || !strings.Contains(resp.Output, "unchanged=true") {
		t.Fatalf("重复设置应报告未变化: %+v %q", resp.Error, resp.Output)
	}
	if dp.applyCount() != before {
		t.Errorf("未变化的 tether 不应重应用接管（%d → %d）", before, dp.applyCount())
	}

	// A failing state write leaves the old setting in memory.
	orig := persistState
	t.Cleanup(func() { persistState = orig })
	persistState = func(*daemon) error { return errors.New("模拟写盘失败") }
	resp = d.cmdTether([]string{"off"})
	if resp.OK {
		t.Fatal("写盘失败不得报告成功")
	}
	if resp.Error == nil || resp.Error.Stage != "state.write" {
		t.Fatalf("写盘失败应归到 state.write: %+v", resp.Error)
	}
	if !strings.Contains(resp.Output, "tether=failed") || !strings.Contains(resp.Output, "config=unchanged") {
		t.Errorf("输出应说明未变化: %q", resp.Output)
	}
	if !d.st.Desired.Tether {
		t.Fatal("写盘失败必须回滚内存中的 tether 设置")
	}
	if got := readState(t, p); !got.Desired.Tether {
		t.Fatal("内存回滚后磁盘内容不应被改写")
	}
	persistState = orig

	// Not running: persisted without touching the data plane.
	d.shutdownCore(core.ReasonDaemonExit)
	before = dp.applyCount()
	resp = d.cmdTether([]string{"off"})
	if !resp.OK {
		t.Fatalf("停服时 tether off 失败: %+v", resp.Error)
	}
	if !strings.Contains(resp.Output, "tether=false") || dp.applyCount() != before {
		t.Errorf("停服时不应重应用接管: %q", resp.Output)
	}
	if got := readState(t, p); got.Desired.Tether {
		t.Fatal("停服时 tether off 应落盘")
	}
}

// mustRead reads a file the test requires to exist.
func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", path, err)
	}
	return data
}
