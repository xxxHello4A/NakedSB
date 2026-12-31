package main

import (
	"context"
	"net"
	"strings"
	"testing"

	"nakedsb.local/manager/internal/store"
)

// v0.2.1: `sb scope uid-list` must rebuild the uid scope from the validated
// {package, uid, user} entries (commands.go), so that `scope all` followed by
// `uid-list` restores the chosen apps and a failure never mutates the state.
func TestScopeUIDListUsesManagedEntries(t *testing.T) {
	simulatePackages(t, map[int]string{0: listingUser0}, nil)
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	d := newTestDaemon(t, p, false)
	entries := []store.UIDEntry{
		{Package: "com.example.browser", UID: 10121, User: 0},
		{Package: "com.example.video", UID: 10148, User: 0},
	}
	d.st.UIDEntries = entries

	if resp := d.cmdScope([]string{"all"}); !resp.OK {
		t.Fatalf("scope all 应成功: %+v", resp.Error)
	}
	if d.st.Desired.Scope != "all" || len(d.st.Desired.UIDs) != 0 {
		t.Fatalf("scope all 后状态异常: %+v", d.st.Desired)
	}

	resp := d.cmdScope([]string{"uid-list"})
	if !resp.OK {
		t.Fatalf("uid-list 应从受管应用重建范围: %+v", resp.Error)
	}
	if d.st.Desired.Scope != "uid" || len(d.st.Desired.UIDs) != 2 {
		t.Fatalf("uid-list 后状态异常: %+v", d.st.Desired)
	}

	// A bare UID list is refused and must not pollute the persisted intent.
	resp = d.cmdScope([]string{"10200,10201"})
	if resp.OK {
		t.Fatal("裸 UID 列表必须被拒绝")
	}
	if d.st.Desired.Scope != "uid" || len(d.st.Desired.UIDs) != 2 {
		t.Fatalf("被拒绝的参数不得污染状态: %+v", d.st.Desired)
	}
	if resp.Error == nil || !strings.Contains(resp.Error.Cause, "scope-apps") {
		t.Fatalf("错误应引导使用 scope-apps: %+v", resp.Error)
	}

	// A failing identity re-validation must not change the desired scope.
	d.cmdScope([]string{"all"})
	d.st.UIDEntries = []store.UIDEntry{{Package: "com.example.gone", UID: 10150, User: 0}}
	resp = d.cmdScope([]string{"uid-list"})
	if resp.OK {
		t.Fatal("包已不存在的受管应用不得通过 uid-list")
	}
	if d.st.Desired.Scope != "all" {
		t.Fatalf("校验失败不得改动 Desired.Scope: %s", d.st.Desired.Scope)
	}
	if resp.Error == nil || resp.Error.Stage != "packages.missing" {
		t.Fatalf("错误应指向 packages.missing: %+v", resp.Error)
	}

	// uid-list without any saved entries is an explicit error, not an empty scope.
	d.st.UIDEntries = nil
	if resp := d.cmdScope([]string{"uid-list"}); resp.OK {
		t.Fatal("没有受管应用列表时 uid-list 必须报错")
	}
}

// v0.2.1: dual apps on HyperOS/MIUI use Android user 999 → uid 9991xxxx.
func TestValidatePackagesAcceptsDualAppUser999(t *testing.T) {
	simulatePackages(t, map[int]string{999: "package:com.example.dual uid:99910000\n"}, nil)
	if err := validatePackages([]store.UIDEntry{{Package: "com.example.dual", UID: 99910000, User: 999}}); err != nil {
		t.Fatalf("Android 用户 999 的双开应用应通过: %v", err)
	}
	// above the 8-digit limit is still rejected without reading packages
	orig := packagesRunner
	t.Cleanup(func() { packagesRunner = orig })
	packagesRunner = func(ctx context.Context, user int) ([]byte, error) {
		t.Fatal("越界 UID 不应触发包列表读取")
		return nil, nil
	}
	if err := validatePackages([]store.UIDEntry{{Package: "com.example.bad", UID: 100000000, User: 0}}); err == nil {
		t.Fatal("超过 8 位的 UID 必须被拒绝")
	}
}

// v0.2.1: a network query failure must not claim the core state is unknown.
func TestDescribeKeepsCoreRunningWhenNetworkUnknown(t *testing.T) {
	p := testPaths(t)
	doc := describe(p, store.Default(), true, 4321, nil)
	if doc.Actual.Core != "running" {
		t.Fatalf("核心运行中不得被网络查询失败覆盖: %q", doc.Actual.Core)
	}
	if doc.Actual.Network != "unknown" {
		t.Fatalf("网络应为 unknown: %q", doc.Actual.Network)
	}
	doc2 := describe(p, store.Default(), false, 0, nil)
	if doc2.Actual.Core != "stopped" {
		t.Fatalf("核心停止时应为 stopped: %q", doc2.Actual.Core)
	}
}

// v0.2.1: the client must accept responses larger than the request limit.
func TestReadLineResponseLimitAllowsLargeOutput(t *testing.T) {
	big := strings.Repeat("x", 300*1024) + "\n"
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		_, _ = c2.Write([]byte(big))
	}()
	data, err := readLineLimit(c1, maxResponseBytes)
	if err != nil {
		t.Fatalf("大响应应被接受: %v", err)
	}
	if len(data) != len(big) {
		t.Fatalf("长度不符: %d != %d", len(data), len(big))
	}
}

func TestReadLineRequestLimitStillEnforced(t *testing.T) {
	big := strings.Repeat("x", 300*1024) + "\n"
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		_, _ = c2.Write([]byte(big))
	}()
	if _, err := readLine(c1); err == nil {
		t.Fatal("请求超过 256KB 必须被拒绝")
	}
}
