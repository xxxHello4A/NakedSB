package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/store"
)

// coreELF builds a minimal ELF64 little-endian header; tail makes two cores
// differ so a replacement is observable.
func coreELF(machine uint16, tail string) []byte {
	hdr := make([]byte, 128)
	hdr[0], hdr[1], hdr[2], hdr[3] = 0x7f, 'E', 'L', 'F'
	hdr[4] = 2 // ELFCLASS64
	hdr[5] = 1 // ELFDATA2LSB
	hdr[6] = 1
	binary.LittleEndian.PutUint16(hdr[16:18], 2)
	binary.LittleEndian.PutUint16(hdr[18:20], machine)
	return append(hdr, []byte(tail)...)
}

func sumOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// prepareCoreDirs creates the two prefixed candidate directories.
func prepareCoreDirs(t *testing.T, p config.Paths) []string {
	t.Helper()
	dirs := coreScanDirs(p)
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dirs
}

func tarGzArchive(t *testing.T, entries [][2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e[0], Mode: 0o755, Size: int64(len(e[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zipArchive(t *testing.T, entries [][2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// versionOnly is the injected `version` probe of the install path.
func versionOnly(t *testing.T, calls *int) core.Runner {
	t.Helper()
	return func(ctx context.Context, path string, args ...string) (string, error) {
		if calls != nil {
			*calls++
		}
		return "sing-box version 1.14.10\n", nil
	}
}

// core-list only lists top-level regular files of the two whitelisted
// directories that really are installable sing-box candidates (AArch64 ELF
// binary or sing-box release archive); symlinks, directories, hidden files and
// unrelated noise (logs, other zips/APKs/ELF tools, wrong-arch cores) are all
// filtered out.
func TestCoreListOfflineWhitelist(t *testing.T) {
	p := testPaths(t)
	dirs := prepareCoreDirs(t, p)
	elf := coreELF(183, "v1")
	x86 := coreELF(62, "v1")
	gz := []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00}
	zp := []byte{'P', 'K', 0x03, 0x04, 0x00, 0x00, 0x00, 0x00}
	mustWrite := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(filepath.Join(dirs[0], "sing-box"), elf)
	mustWrite(filepath.Join(dirs[0], "sing-box-1.14.10.tar.gz"), gz)
	mustWrite(filepath.Join(dirs[0], "notes.txt"), []byte("hello"))
	mustWrite(filepath.Join(dirs[0], "Amktiao.log"), []byte("log"))
	mustWrite(filepath.Join(dirs[0], "unrelated.zip"), zp)
	mustWrite(filepath.Join(dirs[0], "app.apk"), zp)
	mustWrite(filepath.Join(dirs[0], "sqlite3"), elf)
	mustWrite(filepath.Join(dirs[0], "sing-box-amd64"), x86)
	mustWrite(filepath.Join(dirs[0], "sing-box-1.14.10-windows-amd64.zip"), zp)
	mustWrite(filepath.Join(dirs[0], ".hidden"), elf)
	if err := os.Mkdir(filepath.Join(dirs[0], "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(filepath.Join(dirs[0], "nested", "inner-sing-box"), elf)
	if err := os.Symlink(filepath.Join(dirs[0], "sing-box"), filepath.Join(dirs[0], "link-sing-box")); err != nil {
		t.Fatal(err)
	}
	// Not a sing-box name and not even a valid archive: never listed.
	mustWrite(filepath.Join(dirs[1], "core.tgz"), []byte("x"))
	// A real sing-box archive in the second directory is listed.
	mustWrite(filepath.Join(dirs[1], "sing-box-1.14.10-android-arm64.tar.gz"), gz)

	code, out := capture(t, func() int { return runAt(p, []string{"core-list", "--json"}) })
	if code != 0 {
		t.Fatalf("core-list 失败: %s", out)
	}
	var list core.List
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatalf("--json 不是 core-list 文档: %v\n%s", err, out)
	}
	if len(list.Dirs) != 2 || list.Dirs[0] != dirs[0] || list.Dirs[1] != dirs[1] {
		t.Fatalf("dirs 必须是固定扫描顺序: %+v", list.Dirs)
	}
	got := map[string]core.Candidate{}
	for _, it := range list.Items {
		got[it.Name] = it
	}
	for _, banned := range []string{
		"link-sing-box", ".hidden", "nested", "inner-sing-box",
		"notes.txt", "Amktiao.log", "unrelated.zip", "app.apk", "sqlite3",
		"sing-box-amd64", "sing-box-1.14.10-windows-amd64.zip", "core.tgz",
	} {
		if _, ok := got[banned]; ok {
			t.Errorf("不得列出 %s: %+v", banned, list.Items)
		}
	}
	want := map[string]string{
		"sing-box":                              core.KindBinary,
		"sing-box-1.14.10.tar.gz":               core.KindArchive,
		"sing-box-1.14.10-android-arm64.tar.gz": core.KindArchive,
	}
	if len(got) != len(want) {
		t.Fatalf("候选数量不符: %+v", list.Items)
	}
	for name, kind := range want {
		if got[name].Kind != kind || got[name].Size <= 0 || got[name].MTime == 0 {
			t.Errorf("%s 的条目不符: %+v", name, got[name])
		}
	}
	// sing-box related files that are not installable are reported as skipped
	// with a reason; unrelated noise is in neither list.
	skipped := map[string]string{}
	for _, sk := range list.Skipped {
		skipped[sk.Name] = sk.Reason
		if sk.Dir != dirs[0] {
			t.Errorf("Skipped 目录不符: %+v", sk)
		}
	}
	wantSkipped := map[string]string{
		"sing-box-1.14.10-windows-amd64.zip": "平台不匹配，请下载 android-arm64 版本",
		"sing-box-amd64":                     "架构不匹配，请下载 android-arm64 版本",
	}
	if len(skipped) != len(wantSkipped) {
		t.Fatalf("Skipped 数量不符: %+v", list.Skipped)
	}
	for name, reason := range wantSkipped {
		if skipped[name] != reason {
			t.Errorf("%s 的跳过原因应为 %q，实际 %q", name, reason, skipped[name])
		}
	}
	for _, noise := range []string{"notes.txt", "Amktiao.log", "unrelated.zip", "app.apk", "sqlite3", "core.tgz", ".hidden", "nested", "link-sing-box"} {
		if _, ok := skipped[noise]; ok {
			t.Errorf("无关或不合法的条目 %s 不应出现在 Skipped: %+v", noise, list.Skipped)
		}
	}
	code, out = capture(t, func() int { return runAt(p, []string{"core-list"}) })
	if code != 0 || !strings.Contains(out, "candidates=3") || !strings.Contains(out, "candidate.0.kind=binary") {
		t.Fatalf("文本输出不符: %s", out)
	}
	if !strings.Contains(out, "skipped=2") ||
		!strings.Contains(out, "skipped.0.name=sing-box-1.14.10-windows-amd64.zip") ||
		!strings.Contains(out, "skipped.0.reason=平台不匹配，请下载 android-arm64 版本") ||
		!strings.Contains(out, "skipped.1.reason=架构不匹配，请下载 android-arm64 版本") {
		t.Fatalf("文本输出应包含 skipped 段: %s", out)
	}
}

// Offline install: validated, backed up, atomically installed and idempotent.
func TestCoreInstallOfflineReplacesBacksUpAndIsIdempotent(t *testing.T) {
	p := testPaths(t)
	dirs := prepareCoreDirs(t, p)
	oldCore := coreELF(183, "old")
	newCore := coreELF(183, "new-binary")
	writeFakeCoreELF(t, p) // pre-existing managed core
	if err := os.WriteFile(p.Core, oldCore, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirs[0], "sing-box"), newCore, 0o644); err != nil {
		t.Fatal(err)
	}
	run := versionOnly(t, nil)
	origRun := offlineCoreRun
	t.Cleanup(func() { offlineCoreRun = origRun })
	offlineCoreRun = run

	code, out := capture(t, func() int {
		return runAt(p, []string{"core-install", "0/sing-box", strings.ToUpper(sumOf(newCore))})
	})
	if code != 0 {
		t.Fatalf("离线 core-install 失败: %s", out)
	}
	for _, want := range []string{"core-install=ok", "restart=skipped", "daemon=not_running", "backup=ok", "core.version=1.14.10", "previous.sha256=" + sumOf(oldCore)} {
		if !strings.Contains(out, want) {
			t.Errorf("输出缺少 %q: %q", want, out)
		}
	}
	installed := mustRead(t, p.Core)
	if !bytes.Equal(installed, newCore) {
		t.Fatal("新核心未安装")
	}
	info, err := os.Stat(p.Core)
	if err != nil || info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("安装后的核心必须可执行: %v %v", info.Mode(), err)
	}
	if bak := mustRead(t, p.CoreBak); !bytes.Equal(bak, oldCore) {
		t.Fatal("旧核心必须备份到同目录备份槽")
	}
	// No temporary directory is left behind.
	entries, err := os.ReadDir(p.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "core-install-") {
			t.Errorf("临时目录未清理: %s", e.Name())
		}
	}

	// Same file again: nothing is replaced and nothing is restarted.
	code, out = capture(t, func() int { return runAt(p, []string{"core-install", "sing-box"}) })
	if code != 0 || !strings.Contains(out, "unchanged=true") {
		t.Fatalf("重复安装应报告未变化: %s", out)
	}
	if bak := mustRead(t, p.CoreBak); !bytes.Equal(bak, oldCore) {
		t.Fatal("未变化时不应改写备份")
	}

	// A wrong sha256 leaves the installed core untouched.
	code, out = capture(t, func() int {
		return runAt(p, []string{"core-install", "0/sing-box", sumOf([]byte("something else"))})
	})
	if code == 0 || !strings.Contains(out, "stage=core.install.sha256") {
		t.Fatalf("sha256 不匹配必须被拒绝: %s", out)
	}
	if cur := mustRead(t, p.Core); !bytes.Equal(cur, newCore) {
		t.Fatal("被拒绝的安装不得改动现有核心")
	}

	// Path traversal and unknown names are refused before anything is read.
	for _, bad := range []string{"../evil", "0/../sing-box", "/etc/passwd", "2/sing-box", "no-such-file"} {
		code, out = capture(t, func() int { return runAt(p, []string{"core-install", bad}) })
		if code == 0 || !strings.Contains(out, "stage=core.install") {
			t.Errorf("非法参数 %q 必须被拒绝: %s", bad, out)
		}
	}
	// Too many arguments and a malformed sha256 are CLI errors.
	code, out = capture(t, func() int { return runAt(p, []string{"core-install", "sing-box", sumOf(newCore), "extra"}) })
	if code == 0 || !strings.Contains(out, "stage=cli") {
		t.Errorf("多余参数必须被拒绝: %s", out)
	}
	code, out = capture(t, func() int { return runAt(p, []string{"core-install", "sing-box", "abc"}) })
	if code == 0 || !strings.Contains(out, "stage=core.install.sha256") {
		t.Errorf("非法 sha256 必须被拒绝: %s", out)
	}
}

// Archives are extracted into a private directory and only the sing-box member
// is installed; unsafe archives and non-ELF members are refused.
func TestCoreInstallOfflineHandlesArchivesAndRefusesUnsafe(t *testing.T) {
	p := testPaths(t)
	dirs := prepareCoreDirs(t, p)
	writeFakeCoreELF(t, p)
	elf := coreELF(183, "archived")
	run := versionOnly(t, nil)
	origRun := offlineCoreRun
	t.Cleanup(func() { offlineCoreRun = origRun })
	offlineCoreRun = run
	origRunCore := offlineCoreRun
	_ = origRunCore

	if err := os.WriteFile(filepath.Join(dirs[0], "sing-box-1.14.10-linux-arm64.tar.gz"),
		tarGzArchive(t, [][2]string{
			{"sing-box-1.14.10-linux-arm64/LICENSE", "license"},
			{"sing-box-1.14.10-linux-arm64/sing-box", string(elf)},
		}), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out := capture(t, func() int { return runAt(p, []string{"core-install", "sing-box-1.14.10-linux-arm64.tar.gz"}) })
	if code != 0 {
		t.Fatalf("tar.gz 安装失败: %s", out)
	}
	if !bytes.Equal(mustRead(t, p.Core), elf) {
		t.Fatal("归档中的 sing-box 未安装")
	}

	zipCore := coreELF(183, "zipped")
	if err := os.WriteFile(filepath.Join(dirs[1], "bundle.zip"),
		zipArchive(t, [][2]string{{"README.md", "readme"}, {"bin/sing-box", string(zipCore)}}), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out = capture(t, func() int { return runAt(p, []string{"core-install", "1/bundle.zip"}) })
	if code != 0 {
		t.Fatalf("zip 安装失败: %s", out)
	}
	if !bytes.Equal(mustRead(t, p.Core), zipCore) {
		t.Fatal("zip 中的 sing-box 未安装")
	}

	// A traversal member rejects the archive and leaves the core alone.
	if err := os.WriteFile(filepath.Join(dirs[0], "evil.tar.gz"),
		tarGzArchive(t, [][2]string{{"../../etc/evil", "x"}, {"sing-box", string(elf)}}), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out = capture(t, func() int { return runAt(p, []string{"core-install", "evil.tar.gz"}) })
	if code == 0 || !strings.Contains(out, "不安全路径") {
		t.Fatalf("路径穿越归档必须被拒绝: %s", out)
	}
	if !bytes.Equal(mustRead(t, p.Core), zipCore) {
		t.Fatal("被拒绝的归档不得改动现有核心")
	}
	// A wrong architecture inside an archive is rejected by the ELF check.
	if err := os.WriteFile(filepath.Join(dirs[0], "x86.tar.gz"),
		tarGzArchive(t, [][2]string{{"sing-box", string(coreELF(62, "x86"))}}), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out = capture(t, func() int { return runAt(p, []string{"core-install", "x86.tar.gz"}) })
	if code == 0 || !strings.Contains(out, "架构不是 AArch64") {
		t.Fatalf("错误架构必须被拒绝: %s", out)
	}
}

// An offline install refuses while a core is still running or a lease exists:
// replacing the binary under a live service is never implicit.
func TestCoreInstallOfflineRefusesWhileLive(t *testing.T) {
	p := testPaths(t)
	dirs := prepareCoreDirs(t, p)
	writeFakeCoreELF(t, p)
	elf := coreELF(183, "candidate")
	if err := os.WriteFile(filepath.Join(dirs[0], "sing-box"), elf, 0o644); err != nil {
		t.Fatal(err)
	}
	origRun := offlineCoreRun
	t.Cleanup(func() { offlineCoreRun = origRun })
	offlineCoreRun = versionOnly(t, nil)

	// A lease file means the old rules may still be installed.
	if err := os.WriteFile(p.Lease, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := capture(t, func() int { return runAt(p, []string{"core-install", "sing-box"}) })
	if code == 0 || !strings.Contains(out, "接管租约") {
		t.Fatalf("存在租约时必须拒绝离线安装: %s", out)
	}
	_ = os.Remove(p.Lease)

	// A recorded core process that is provably still the managed core.
	procDir := filepath.Join(p.ProcDir, "4242")
	if err := os.MkdirAll(procDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p.Core, filepath.Join(procDir, "exe")); err != nil {
		t.Fatal(err)
	}
	st := store.Default()
	st.Core.PID = 4242
	if _, err := store.Save(p.State, st); err != nil {
		t.Fatal(err)
	}
	code, out = capture(t, func() int { return runAt(p, []string{"core-install", "sing-box"}) })
	if code == 0 || !strings.Contains(out, "核心仍在运行") {
		t.Fatalf("核心仍在运行时必须拒绝离线安装: %s", out)
	}
	if cur := mustRead(t, p.Core); bytes.Equal(cur, elf) {
		t.Fatal("被拒绝的安装不得替换核心")
	}
}

// runningDaemonCore prepares a daemon with a running core and a valid effective
// configuration, so a core replacement goes through the real reload flow.
func runningDaemonCore(t *testing.T) (*daemon, config.Paths, *fakeDataPlane) {
	t.Helper()
	p := testPaths(t)
	writeTestConfig(t, p)
	writeFakeCoreELF(t, p)
	d := newTestDaemon(t, p, true)
	if err := rebuildEffectiveAt(p, false, nil, true); err != nil {
		t.Fatalf("rebuildEffectiveAt: %v", err)
	}
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	t.Cleanup(func() { d.shutdownCore(core.ReasonDaemonExit) })
	dp := d.nr.(*fakeDataPlane)
	dp.setStatus("up", "all")
	return d, p, dp
}

// Online install on a running service: the previous core is kept in the backup
// slot and the service is reloaded through the core-replace flow.
func TestDaemonCoreInstallReloadsRunningService(t *testing.T) {
	d, p, _ := runningDaemonCore(t)
	dirs := prepareCoreDirs(t, p)
	oldCore := mustRead(t, p.Core)
	newCore := coreELF(183, "installed")
	if err := os.WriteFile(filepath.Join(dirs[0], "sing-box"), newCore, 0o644); err != nil {
		t.Fatal(err)
	}
	d.coreRun = versionOnly(t, nil)

	resp := d.cmdCoreInstall([]string{"0/sing-box"})
	if !resp.OK {
		t.Fatalf("运行中安装核心失败: %+v %q", resp.Error, resp.Output)
	}
	for _, want := range []string{"core-install=ok", "restart=ok", "backup=ok", "core=running:true"} {
		if !strings.Contains(resp.Output, want) {
			t.Errorf("输出缺少 %q: %q", want, resp.Output)
		}
	}
	if !bytes.Equal(mustRead(t, p.Core), newCore) {
		t.Fatal("新核心未安装")
	}
	if !bytes.Equal(mustRead(t, p.CoreBak), oldCore) {
		t.Fatal("旧核心必须留在备份槽，便于回滚")
	}
	if !d.sup.Running() {
		t.Fatal("重载后核心应继续运行")
	}
	if !strings.Contains(resp.Output, "config=changed") {
		t.Errorf("应说明状态已变化: %q", resp.Output)
	}
}

// A stopped service is never started by an install.
func TestDaemonCoreInstallNeverStartsStoppedService(t *testing.T) {
	p := testPaths(t)
	dirs := prepareCoreDirs(t, p)
	writeFakeCoreELF(t, p)
	d := newTestDaemon(t, p, false)
	d.coreRun = versionOnly(t, nil)
	newCore := coreELF(183, "candidate")
	if err := os.WriteFile(filepath.Join(dirs[0], "sing-box"), newCore, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := d.persist(); err != nil {
		t.Fatal(err)
	}
	resp := d.cmdCoreInstall([]string{"sing-box"})
	if !resp.OK {
		t.Fatalf("停服时安装核心失败: %+v", resp.Error)
	}
	if !strings.Contains(resp.Output, "restart=skipped") || !strings.Contains(resp.Output, "core=running:false") {
		t.Errorf("停服时不应启动服务: %q", resp.Output)
	}
	if d.sup.Running() {
		t.Fatal("未运行的服务不得被自动拉起")
	}
}

// A new core rejected by the config check leaves the service and the previous
// core untouched, and the rejected binary does not stay in the backup slot.
func TestDaemonCoreInstallRejectedBeforeReloadRestoresCore(t *testing.T) {
	d, p, _ := runningDaemonCore(t)
	dirs := prepareCoreDirs(t, p)
	oldCore := mustRead(t, p.Core)
	newCore := coreELF(183, "rejected")
	if err := os.WriteFile(filepath.Join(dirs[0], "sing-box"), newCore, 0o644); err != nil {
		t.Fatal(err)
	}
	d.coreRun = versionOnly(t, nil)
	d.checkCore = func(path string, opts core.Options) (*core.Info, error) {
		if path == p.Core {
			return nil, &core.CheckError{Stage: "core.check", Cause: core.CheckFailureSummary(1, 3), Permanent: true, Hint: "检查协议、字段与 tag；旧配置未更改"}
		}
		return &core.Info{Path: path, Version: "1.14.10", VersionKnown: true, ELF: "ELF64 LSB AArch64"}, nil
	}

	resp := d.cmdCoreInstall([]string{"0/sing-box"})
	if resp.OK {
		t.Fatal("新核心被拒绝时不得报告成功")
	}
	if resp.Error == nil || resp.Error.Stage != "core.check" {
		t.Fatalf("应如实报告配置校验失败: %+v", resp.Error)
	}
	if !strings.Contains(resp.Output, "core.restored=true") || !strings.Contains(resp.Output, "core=running:true") {
		t.Errorf("输出应说明旧核心仍在服务: %q", resp.Output)
	}
	if !bytes.Equal(mustRead(t, p.Core), oldCore) {
		t.Fatal("旧核心必须恢复")
	}
	if _, err := os.Stat(p.CoreBak); !os.IsNotExist(err) {
		t.Fatalf("被拒绝的核心不应留在备份槽: %v", err)
	}
	if !d.sup.Running() {
		t.Fatal("服务不应被中断")
	}
	if !d.st.Desired.Running {
		t.Fatal("期望运行意图不得被改写")
	}
}

// A replacement that fails after the old core was stopped brings the service
// back with the old core and reports that real outcome.
func TestDaemonCoreInstallReloadFailureRestoresService(t *testing.T) {
	d, p, dp := runningDaemonCore(t)
	dirs := prepareCoreDirs(t, p)
	oldCore := mustRead(t, p.Core)
	newCore := coreELF(183, "broken")
	if err := os.WriteFile(filepath.Join(dirs[0], "sing-box"), newCore, 0o644); err != nil {
		t.Fatal(err)
	}
	d.coreRun = versionOnly(t, nil)
	// The derived configuration check accepts the new core, the start of the new
	// generation does not: the second core check fails.
	calls := 0
	d.checkCore = func(path string, opts core.Options) (*core.Info, error) {
		if path == p.Core {
			calls++
			if calls == 2 {
				return nil, &core.CheckError{Stage: "core.version", Cause: "核心无法执行 version（可能不是本机 ABI 或缺少执行权限）", Permanent: true, Hint: "重新放置官方 arm64 核心"}
			}
		}
		return &core.Info{Path: path, Version: "1.14.10", VersionKnown: true, ELF: "ELF64 LSB AArch64"}, nil
	}
	dp.setStatus("up", "all")

	resp := d.cmdCoreInstall([]string{"0/sing-box"})
	if resp.OK {
		t.Fatal("新核心启动失败时不得报告成功")
	}
	if resp.Error == nil || resp.Error.Stage != "config.verify" {
		t.Fatalf("应报告旧服务已恢复: %+v", resp.Error)
	}
	if !strings.Contains(resp.Output, "core.restored=true") {
		t.Errorf("输出应说明核心已换回: %q", resp.Output)
	}
	if !bytes.Equal(mustRead(t, p.Core), oldCore) {
		t.Fatal("旧核心必须恢复")
	}
	if !d.sup.Running() {
		t.Fatal("旧服务必须恢复运行")
	}
	if !d.st.Desired.Running || d.st.Network.State != "up" {
		t.Fatalf("恢复后的状态不符: running=%t network=%s", d.st.Desired.Running, d.st.Network.State)
	}
}

// Installing a core for a stopped service is a pure file operation: it writes
// no state and therefore also succeeds while the state file cannot be written.
func TestDaemonCoreInstallStoppedWritesNoState(t *testing.T) {
	p := testPaths(t)
	dirs := prepareCoreDirs(t, p)
	writeFakeCoreELF(t, p)
	d := newTestDaemon(t, p, false)
	d.coreRun = versionOnly(t, nil)
	newCore := coreELF(183, "candidate")
	if err := os.WriteFile(filepath.Join(dirs[0], "sing-box"), newCore, 0o644); err != nil {
		t.Fatal(err)
	}
	orig := persistState
	t.Cleanup(func() { persistState = orig })
	writes := 0
	persistState = func(*daemon) error { writes++; return os.ErrPermission }

	resp := d.cmdCoreInstall([]string{"sing-box"})
	if !resp.OK {
		t.Fatalf("停服安装不应依赖状态写盘: %+v", resp.Error)
	}
	if writes != 0 {
		t.Fatalf("停服安装不应写状态（%d 次）", writes)
	}
	if !bytes.Equal(mustRead(t, p.Core), newCore) {
		t.Fatal("新核心未安装")
	}
}

// A replacement whose new generation never becomes ready is rolled back: the
// restored core is started again and the truthful outcome is reported.
func TestDaemonCoreInstallUnreadyGenerationIsRolledBack(t *testing.T) {
	fastTimers(t)
	d, p, dp := runningDaemonCore(t)
	dirs := prepareCoreDirs(t, p)
	oldCore := mustRead(t, p.Core)
	newCore := coreELF(183, "unready")
	if err := os.WriteFile(filepath.Join(dirs[0], "sing-box"), newCore, 0o644); err != nil {
		t.Fatal(err)
	}
	d.coreRun = versionOnly(t, nil)
	// The transparent listeners never come up for the new generation.
	dp.mu.Lock()
	dp.listeners = false
	dp.mu.Unlock()

	resp := d.cmdCoreInstall([]string{"0/sing-box"})
	if resp.OK {
		t.Fatal("新核心未就绪时不得报告成功")
	}
	if resp.Error == nil || resp.Error.Stage != "core.restart" {
		t.Fatalf("应报告旧服务恢复未就绪: %+v", resp.Error)
	}
	if !strings.Contains(resp.Output, "core.restored=true") {
		t.Errorf("输出应说明核心已换回: %q", resp.Output)
	}
	if !bytes.Equal(mustRead(t, p.Core), oldCore) {
		t.Fatal("旧核心必须恢复")
	}
	if _, err := os.Stat(p.CoreBak); !os.IsNotExist(err) {
		t.Fatalf("被拒绝的核心不应留在备份槽: %v", err)
	}
	if !d.st.Desired.Running {
		t.Fatal("期望运行意图不得被改写")
	}
}
