package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nakedsb.local/manager/internal/store"
)

// simulatePackages installs a fake package service for one test. It records the
// users that were asked for, so a test can also assert how many bounded reads
// happened.
func simulatePackages(t *testing.T, perUser map[int]string, fail map[int]error) *[]int {
	t.Helper()
	orig := packagesRunner
	t.Cleanup(func() { packagesRunner = orig })
	var asked []int
	packagesRunner = func(ctx context.Context, user int) ([]byte, error) {
		asked = append(asked, user)
		if err, bad := fail[user]; bad {
			return nil, err
		}
		out, ok := perUser[user]
		if !ok {
			return nil, &packageError{Stage: "packages.read", Cause: "模拟：无法读取用户包列表"}
		}
		return []byte(out), nil
	}
	return &asked
}

const listingUser0 = "package:com.example.browser uid:10121\npackage:com.example.video uid:10148\npackage:com.android.shared.a uid:10099\npackage:com.android.shared.b uid:10099\n"

func TestValidatePackagesAcceptsCurrentUID(t *testing.T) {
	asked := simulatePackages(t, map[int]string{0: listingUser0}, nil)
	err := validatePackages([]store.UIDEntry{
		{Package: "com.example.browser", UID: 10121, User: 0},
		{Package: "com.example.video", UID: 10148, User: 0},
	})
	if err != nil {
		t.Fatalf("当前 UID 应通过核验: %v", err)
	}
	if len(*asked) != 1 || (*asked)[0] != 0 {
		t.Fatalf("同一用户只应读取一次包列表，实际 %v", *asked)
	}
}

func TestValidatePackagesEmptyListNeedsNoDevice(t *testing.T) {
	orig := packagesRunner
	t.Cleanup(func() { packagesRunner = orig })
	packagesRunner = func(ctx context.Context, user int) ([]byte, error) {
		t.Fatal("空列表不应访问系统包服务")
		return nil, nil
	}
	if err := validatePackages(nil); err != nil {
		t.Fatalf("空列表应直接通过: %v", err)
	}
}

func TestValidatePackagesRejectsMissingPackage(t *testing.T) {
	simulatePackages(t, map[int]string{0: listingUser0}, nil)
	err := validatePackages([]store.UIDEntry{{Package: "com.example.gone", UID: 10150, User: 0}})
	if err == nil {
		t.Fatal("已卸载的应用不得通过核验")
	}
	if !strings.Contains(err.Error(), "不存在") || !strings.Contains(err.Error(), "com.example.gone") {
		t.Fatalf("原因必须写明失踪的包名: %v", err)
	}
	info := packageErrorInfo(err)
	if info == nil || info.Stage != "packages.missing" || info.Retryable {
		t.Fatalf("应给出 packages.missing 且不可重试: %+v", info)
	}
}

func TestValidatePackagesRejectsStaleUIDAfterReinstall(t *testing.T) {
	simulatePackages(t, map[int]string{0: listingUser0}, nil)
	err := validatePackages([]store.UIDEntry{{Package: "com.example.video", UID: 10148, User: 0}, {Package: "com.example.browser", UID: 10199, User: 0}})
	if err == nil {
		t.Fatal("UID 已变化时不得沿用旧值")
	}
	info := packageErrorInfo(err)
	if info.Stage != "packages.uid_changed" {
		t.Fatalf("stage 应为 packages.uid_changed: %+v", info)
	}
	if !strings.Contains(info.Cause, "10199") || !strings.Contains(info.Cause, "10121") {
		t.Fatalf("原因必须同时写明旧 UID 与系统当前 UID: %s", info.Cause)
	}
}

func TestValidatePackagesRejectsSharedUID(t *testing.T) {
	simulatePackages(t, map[int]string{0: listingUser0}, nil)
	err := validatePackages([]store.UIDEntry{{Package: "com.android.shared.a", UID: 10099, User: 0}})
	if err == nil {
		t.Fatal("共享 UID 不得通过核验")
	}
	info := packageErrorInfo(err)
	if info.Stage != "packages.shared_uid" {
		t.Fatalf("stage 应为 packages.shared_uid: %+v", info)
	}
	if !strings.Contains(info.Cause, "com.android.shared.b") {
		t.Fatalf("原因应指出共用同一 UID 的另一个包: %s", info.Cause)
	}
}

func TestValidatePackagesRejectsDuplicateUIDAcrossEntries(t *testing.T) {
	// 两个不同包名声称同一个 UID：各自在系统里都存在，但条目本身自相矛盾。
	listing := "package:com.example.one uid:10121\npackage:com.example.two uid:10122\n"
	simulatePackages(t, map[int]string{0: listing}, nil)
	err := validatePackages([]store.UIDEntry{{Package: "com.example.one", UID: 10121, User: 0}, {Package: "com.example.two", UID: 10121, User: 0}})
	if err == nil {
		t.Fatal("两个包名共用同一个 UID 的条目必须被拒绝")
	}
	if !strings.Contains(err.Error(), "com.example.two") {
		t.Fatalf("原因应写明冲突条目: %v", err)
	}
}

func TestValidatePackagesRejectsInvalidEntryWithoutReading(t *testing.T) {
	orig := packagesRunner
	t.Cleanup(func() { packagesRunner = orig })
	packagesRunner = func(ctx context.Context, user int) ([]byte, error) {
		t.Fatal("非法条目不应访问系统包服务")
		return nil, nil
	}
	cases := []store.UIDEntry{
		{Package: "", UID: 10121, User: 0},
		{Package: "not a package", UID: 10121, User: 0},
		{Package: "com.example.browser", UID: 0, User: 0},
		{Package: "com.example.browser", UID: -5, User: 0},
		{Package: "com.example.browser", UID: 10121, User: -1},
	}
	for _, e := range cases {
		err := validatePackages([]store.UIDEntry{e})
		if err == nil {
			t.Fatalf("非法条目应被拒绝: %+v", e)
		}
		if info := packageErrorInfo(err); info.Stage != "packages.invalid" {
			t.Fatalf("stage 应为 packages.invalid: %+v", info)
		}
	}
}

func TestValidatePackagesResolvesPerAndroidUser(t *testing.T) {
	asked := simulatePackages(t, map[int]string{
		0:  "package:com.example.browser uid:10121\n",
		10: "package:com.example.browser uid:1010121\n",
	}, nil)
	err := validatePackages([]store.UIDEntry{
		{Package: "com.example.browser", UID: 10121, User: 0},
		{Package: "com.example.browser", UID: 1010121, User: 10},
	})
	if err != nil {
		t.Fatalf("不同 Android 用户的同一包应各自按所在用户核验: %v", err)
	}
	if len(*asked) != 2 || (*asked)[0] != 0 || (*asked)[1] != 10 {
		t.Fatalf("每个用户应各读取一次且按用户号排序: %v", *asked)
	}
	// 主用户的 UID 不能借用到工作资料用户。
	err = validatePackages([]store.UIDEntry{{Package: "com.example.browser", UID: 10121, User: 10}})
	if err == nil || packageErrorInfo(err).Stage != "packages.uid_changed" {
		t.Fatalf("跨用户沿用 UID 必须被拒绝: %v", err)
	}
}

func TestValidatePackagesFailsClosedWhenListingUnavailable(t *testing.T) {
	simulatePackages(t, map[int]string{}, map[int]error{0: &packageError{Stage: "packages.read", Cause: "读取用户 0 的包列表超时（4s）"}})
	err := validatePackages([]store.UIDEntry{{Package: "com.example.browser", UID: 10121, User: 0}})
	if err == nil {
		t.Fatal("读不到系统包列表时必须拒绝准入")
	}
	info := packageErrorInfo(err)
	if info.Stage != "packages.read" || !strings.Contains(info.Cause, "超时") {
		t.Fatalf("应保留读取失败原因: %+v", info)
	}
}

func TestValidatePackagesRejectsEmptyOrGarbageListing(t *testing.T) {
	simulatePackages(t, map[int]string{0: "  \nnot a listing\npackage: uid:0\n"}, nil)
	err := validatePackages([]store.UIDEntry{{Package: "com.example.browser", UID: 10121, User: 0}})
	if err == nil || packageErrorInfo(err).Stage != "packages.read" {
		t.Fatalf("无法解析的包列表必须按读取失败处理: %v", err)
	}
}

func TestParsePackageListToleratesNoise(t *testing.T) {
	list, err := parsePackageList(0, []byte("package:com.example.a uid:10001 extra\n\r\nWARNING: linker: noise\npackage:com.example.b uid:10002\npackage:com.example.a uid:10003\n"))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(list) != 2 || list[0].Package != "com.example.a" || list[0].UID != 10001 || list[1].User != 0 {
		t.Fatalf("解析结果不符: %+v", list)
	}
}

func TestPackagesCmdlineIsFixedAndControlled(t *testing.T) {
	argv, err := packagesCmdline(10)
	if err != nil {
		t.Fatalf("合法用户号不应失败: %v", err)
	}
	want := []string{"/system/bin/cmd", "package", "list", "packages", "-U", "--user", "10"}
	if strings.Join(argv, " ") != strings.Join(want, " ") {
		t.Fatalf("命令必须是受控的固定 argv: %v", argv)
	}
	for _, bad := range []int{-1, 1000, 99999} {
		if _, err := packagesCmdline(bad); err == nil {
			t.Fatalf("非法用户号必须被拒绝: %d", bad)
		}
	}
}

// TestPackagesReadIsTimeLimited exercises the real runner with a stand-in for
// /system/bin/cmd that never answers: admission must fail within the window
// instead of stalling the caller.
func TestPackagesReadIsTimeLimited(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "fake-cmd")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Skipf("无法创建替身命令: %v", err)
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("缺少 /bin/sh")
	}
	origCmd, origTimeout := packagesCommand, packagesTimeout
	t.Cleanup(func() { packagesCommand, packagesTimeout = origCmd, origTimeout })
	packagesCommand, packagesTimeout = fake, 120*time.Millisecond

	start := time.Now()
	out, err := runPackagesCommand(context.Background(), 0)
	if err == nil {
		t.Fatalf("替身命令不应成功: %s", out)
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("限时读取未生效，耗时 %s", elapsed)
	}
	info := packageErrorInfo(err)
	if info.Stage != "packages.read" || !strings.Contains(info.Cause, "超时") {
		t.Fatalf("超时必须报 packages.read 且写明超时: %+v", info)
	}
}

func TestRunPackagesCommandRejectsOversizedOutput(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "fake-cmd")
	// 输出超过 packagesMaxOutput 的列表必须被截断并报错，而不是无界缓冲。
	script := "#!/bin/sh\ni=0\nwhile [ $i -lt 2000 ]; do echo \"package:com.example.p$i uid:1$i\"; i=$((i+1)); done\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Skipf("无法创建替身命令: %v", err)
	}
	origCmd, origTimeout := packagesCommand, packagesTimeout
	t.Cleanup(func() { packagesCommand, packagesTimeout = origCmd, origTimeout })
	packagesCommand, packagesTimeout = fake, 5*time.Second
	origMax := packagesMaxOutput
	packagesMaxOutput = 64
	t.Cleanup(func() { packagesMaxOutput = origMax })

	if _, err := runPackagesCommand(context.Background(), 0); err == nil {
		t.Fatal("超出上限的输出必须报错")
	}
}

// TestPackageErrorInfoIsReportableByCLI checks the end-to-end shape: a rejected
// admission prints the documented stage/cause/hint lines.
func TestPackageErrorInfoIsReportableByCLI(t *testing.T) {
	err := &packageError{Stage: "packages.missing", Cause: "应用 x 已不存在", Hint: "重新选择应用"}
	code, out := capture(t, func() int { return fail("scope-apps", packageErrorInfo(err)) })
	if code == 0 {
		t.Fatal("准入失败必须返回非零退出码")
	}
	for _, want := range []string{"stage=packages.missing", "cause=应用 x 已不存在", "hint=重新选择应用", "retryable=false"} {
		if !strings.Contains(out, want) {
			t.Fatalf("输出缺少 %q: %s", want, out)
		}
	}
	if packageErrorInfo(nil) != nil {
		t.Fatal("nil 错误不应生成 ErrorInfo")
	}
	if info := packageErrorInfo(errors.New("其它错误")); info.Stage != "packages" {
		t.Fatalf("未知错误应归入 packages: %+v", info)
	}
}

// TestScopeAppsAdmissionFixture documents the payload the WebUI sends, so a
// call site can be wired with validatePackages(entries) unchanged.
func TestScopeAppsPayloadDecodesToUIDEntries(t *testing.T) {
	payload := `[{"package":"com.example.browser","uid":10121,"user":0}]`
	raw, err := base64.RawURLEncoding.DecodeString(base64.RawURLEncoding.EncodeToString([]byte(payload)))
	if err != nil {
		t.Fatal(err)
	}
	var entries []store.UIDEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatalf("WebUI 载荷应能解码为 []store.UIDEntry: %v", err)
	}
	simulatePackages(t, map[int]string{0: listingUser0}, nil)
	if err := validatePackages(entries); err != nil {
		t.Fatalf("真实载荷应通过核验: %v", err)
	}
}
