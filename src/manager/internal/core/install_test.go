package core

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// fakeCoreBytes is a minimal ELF64 little-endian header for the given machine.
func fakeCoreBytes(machine uint16) []byte {
	hdr := make([]byte, 128)
	hdr[0], hdr[1], hdr[2], hdr[3] = 0x7f, 'E', 'L', 'F'
	hdr[4] = elfClass64
	hdr[5] = elfData2LSB
	hdr[6] = 1
	binary.LittleEndian.PutUint16(hdr[16:18], 2)
	binary.LittleEndian.PutUint16(hdr[18:20], machine)
	return hdr
}

// versionRunner answers `version` like the real core and records the calls.
func versionRunner(out string, err error, calls *[]string) Runner {
	return func(ctx context.Context, path string, args ...string) (string, error) {
		if calls != nil {
			*calls = append(*calls, strings.Join(args, " "))
		}
		return out, err
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}

// tarGzBytes packs name→content pairs into a .tar.gz archive.
func tarGzBytes(t *testing.T, entries [][2]string) []byte {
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

// zipBytes packs name→content pairs into a .zip archive.
func zipBytes(t *testing.T, entries [][2]string) []byte {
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

func TestScanCandidatesListsRegularTopLevelFilesOnly(t *testing.T) {
	dir := t.TempDir()
	elf := fakeCoreBytes(emAArch64)
	gz := []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00}
	zp := []byte{'P', 'K', 0x03, 0x04, 0x00, 0x00, 0x00, 0x00}

	// Kept: sing-box binaries (AArch64 ELF) and sing-box archives (matching magic).
	writeFile(t, filepath.Join(dir, "sing-box"), elf, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10"), elf, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10-android-arm64.tar.gz"), gz, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10-linux-arm64-musl.tar.gz"), gz, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10.zip"), zp, 0o644)

	// Filtered: noise, unrelated archives/APKs/ELF tools, wrong target, fake magic.
	writeFile(t, filepath.Join(dir, "notes.txt"), []byte("hello"), 0o644)
	writeFile(t, filepath.Join(dir, "Amktiao.log"), []byte("log line"), 0o644)
	writeFile(t, filepath.Join(dir, "AgyLocale-source.zip"), zp, 0o644)
	writeFile(t, filepath.Join(dir, "app-releaseTest.apk"), zp, 0o644)
	writeFile(t, filepath.Join(dir, "sqlite3"), elf, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-amd64"), fakeCoreBytes(62), 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10-windows-amd64.zip"), zp, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10-android-armv7.tar.gz"), gz, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-fake.tar.gz"), []byte("x"), 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-notes.txt"), []byte("note"), 0o644)
	writeFile(t, filepath.Join(dir, ".hidden"), elf, 0o644)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "sub", "nested-sing-box"), elf, 0o644)
	if err := os.Symlink(filepath.Join(dir, "sing-box"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}

	list := ScanCandidates([]string{dir, filepath.Join(dir, "absent")})
	if len(list.Dirs) != 2 || list.Dirs[0] != dir {
		t.Fatalf("dirs 必须原样返回扫描顺序: %+v", list.Dirs)
	}
	kinds := map[string]string{}
	for _, it := range list.Items {
		kinds[it.Name] = it.Kind
		if it.Dir != dir {
			t.Errorf("条目目录不符: %+v", it)
		}
	}
	for _, hidden := range []string{".hidden", "sub", "nested-sing-box", "link"} {
		if _, ok := kinds[hidden]; ok {
			t.Errorf("不应列出 %s: %+v", hidden, list.Items)
		}
	}
	want := map[string]string{
		"sing-box":                                 KindBinary,
		"sing-box-1.14.10":                         KindBinary,
		"sing-box-1.14.10-android-arm64.tar.gz":    KindArchive,
		"sing-box-1.14.10-linux-arm64-musl.tar.gz": KindArchive,
		"sing-box-1.14.10.zip":                     KindArchive,
	}
	if len(kinds) != len(want) {
		t.Fatalf("条目数量不符: %+v", list.Items)
	}
	for name, kind := range want {
		if kinds[name] != kind {
			t.Errorf("%s 类型应为 %s，实际 %s", name, kind, kinds[name])
		}
	}
}

// The scan filters by name (zero I/O) before looking at content: a cluttered
// directory must not consume the per-directory candidate quota, otherwise a
// real sing-box archive sorted after the noise would be dropped.
func TestScanCandidatesQuotaCountsAcceptedOnly(t *testing.T) {
	dir := t.TempDir()
	elf := fakeCoreBytes(emAArch64)
	gz := []byte{0x1f, 0x8b, 0x08, 0x00}
	for i := 0; i < maxCandidatesPerDir+20; i++ {
		name := "aaa-noise-" + strconv.Itoa(i) + ".txt"
		writeFile(t, filepath.Join(dir, name), []byte("noise"), 0o644)
	}
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10-android-arm64.tar.gz"), gz, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box"), elf, 0o644)
	list := ScanCandidates([]string{dir})
	if len(list.Items) != 2 {
		t.Fatalf("过滤后的候选不应被杂乱文件挤出配额: %+v", list.Items)
	}
	if list.Items[0].Name != "sing-box" || list.Items[1].Name != "sing-box-1.14.10-android-arm64.tar.gz" {
		t.Fatalf("候选顺序或名称不符: %+v", list.Items)
	}
}

// Name rules: only sing-box archives for Android/unspecified targets and
// sing-box binary names pass the name filter; other platforms/architectures
// and unrelated files never do.
func TestCoreCandidateNameFilter(t *testing.T) {
	archives := map[string]bool{
		"sing-box.zip":                                true,
		"sing-box.tar.gz":                             true,
		"sing-box-1.14.10-android-arm64.tar.gz":       true,
		"sing-box-1.14.0-beta.6-android-arm64.tar.gz": true,
		"sing-box-1.14.10-linux-arm64-musl.tar.gz":    true,
		"sing-box-1.14.10-arm64.tar.gz":               true,
		"sing-box-1.14.10.tgz":                        true,
		"sing-box-1.14.10-linux-arm64-musl.tgz":       true,
		"AgyLocale-source.zip":                        false,
		"app-releaseTest.apk":                         false,
		"sing-box-1.14.10-android-arm64.apk":          false,
		"sing-box-1.14.10-linux-amd64.tar.gz":         false,
		"sing-box-1.14.10-windows-amd64.zip":          false,
		"sing-box-1.14.10-windows-arm64.zip":          false,
		"sing-box-1.14.10-darwin-arm64.tar.gz":        false,
		"sing-box-1.14.10-android-armv7.tar.gz":       false,
		"sing-box-1.14.10-linux-armv6.tar.gz":         false,
		"sing-box-1.14.10-linux-arm.tar.gz":           false,
		"sing-box-1.14.10-linux-386.tar.gz":           false,
		"sing-box-1.14.10-linux-x86_64.tar.gz":        false,
		"sing-box-1.14.10-freebsd-arm64.tar.gz":       false,
		"sing-box-1.14.10-linux-mipsle.tar.gz":        false,
		"sing-box-1.14.10-linux-riscv64.tar.gz":       false,
		"sing-box-1.14.10-linux-loong64.tar.gz":       false,
		"other-1.0-android-arm64.tar.gz":              false,
		"sing-box-1.14.10-android-arm64.sha256":       false,
	}
	for name, want := range archives {
		if got := isCoreArchiveName(name); got != want {
			t.Errorf("isCoreArchiveName(%q) = %v，期望 %v", name, got, want)
		}
	}
	binaries := map[string]bool{
		"sing-box":                       true,
		"sing-box-latest":                true,
		"sing-box_1.14.10":               true,
		"sing-box-1.14.10-android-arm64": true,
		"sing-box.tar.gz":                false,
		"sing-box.zip":                   false,
		"sing-box-1.14.10.txt":           false,
		"sing-box.log":                   false,
		"sing-box.json":                  false,
		"sing-box.sha256":                false,
		"sing-box.sh":                    false,
		"sqlite3":                        false,
		"singbox":                        false,
		"other-sing-box":                 false,
	}
	for name, want := range binaries {
		if got := isCoreBinaryName(name); got != want {
			t.Errorf("isCoreBinaryName(%q) = %v，期望 %v", name, got, want)
		}
	}
}

func TestResolveCandidateWhitelistRejectsTraversal(t *testing.T) {
	d0, d1 := t.TempDir(), t.TempDir()
	elf := fakeCoreBytes(emAArch64)
	writeFile(t, filepath.Join(d0, "sing-box"), elf, 0o644)
	writeFile(t, filepath.Join(d1, "tmp-core"), elf, 0o644)
	if err := os.Symlink(filepath.Join(d1, "tmp-core"), filepath.Join(d0, "evil")); err != nil {
		t.Fatal(err)
	}
	dirs := []string{d0, d1}

	got, err := ResolveCandidate(dirs, "sing-box")
	if err != nil || got != filepath.Join(d0, "sing-box") {
		t.Fatalf("裸文件名应先在第一个目录查找: %q %v", got, err)
	}
	got, err = ResolveCandidate(dirs, "tmp-core")
	if err != nil || got != filepath.Join(d1, "tmp-core") {
		t.Fatalf("裸文件名应继续查找第二个目录: %q %v", got, err)
	}
	got, err = ResolveCandidate(dirs, "1/tmp-core")
	if err != nil || got != filepath.Join(d1, "tmp-core") {
		t.Fatalf("目录序号形式应生效: %q %v", got, err)
	}
	if _, err := ResolveCandidate(dirs, "1/sing-box"); err == nil {
		t.Fatal("目录序号限定后不应跨目录命中")
	}
	bad := []string{
		"", "/etc/passwd", "../sing-box", "0/../sing-box", "a/b/c", "0/sing-box/x",
		" sing-box", "sing-box ", "0/ evil", "2/tmp-core", "x/tmp-core", "-1/tmp-core",
		"evil", "..", ".", "..%2f", "sub/sing-box", "0\\sing-box",
	}
	for _, arg := range bad {
		if _, err := ResolveCandidate(dirs, arg); err == nil {
			t.Errorf("参数 %q 必须被拒绝", arg)
		} else if !strings.Contains(err.Error(), "core.install") {
			t.Errorf("参数 %q 的错误缺少契约字段: %v", arg, err)
		}
	}
	// An oversized sparse file is refused by size, not loaded into memory.
	big := filepath.Join(d0, "huge.bin")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxCoreInputBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := ResolveCandidate(dirs, "huge.bin"); err == nil || !strings.Contains(err.Error(), "128 MiB") {
		t.Fatalf("超大文件必须被拒绝: %v", err)
	}
}

func TestPrepareCandidateAcceptsELFAndChecksSHA256(t *testing.T) {
	src := t.TempDir()
	elf := fakeCoreBytes(emAArch64)
	path := filepath.Join(src, "sing-box")
	writeFile(t, path, elf, 0o644) // a download has no exec bit
	work := t.TempDir()
	var calls []string
	run := versionRunner("sing-box version 1.14.10\n", nil, &calls)

	p, err := PrepareCandidate(path, "", work, run)
	if err != nil {
		t.Fatalf("合法 ELF 应通过: %v", err)
	}
	defer p.Cleanup()
	if p.Version != "1.14.10" || p.CoreSHA256 != sha256Hex(elf) || p.SourceSHA256 != p.CoreSHA256 {
		t.Fatalf("候选信息不符: %+v", p)
	}
	if len(calls) != 1 || calls[0] != "version" {
		t.Fatalf("必须运行 version 且不带其它参数: %v", calls)
	}
	info, err := os.Stat(p.Path)
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("校验副本应为 0755: %v %v", info, err)
	}
	// The temporary copy is removed by Cleanup.
	dir := filepath.Dir(p.Path)
	p.Cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("Cleanup 必须删除私有目录: %v", err)
	}

	// Matching sha256 (upper case accepted) passes, a different one fails.
	if _, err := PrepareCandidate(path, strings.ToUpper(sha256Hex(elf)), work, run); err != nil {
		t.Fatalf("匹配的 sha256 应通过: %v", err)
	}
	other := sha256Hex([]byte("other content"))
	_, err = PrepareCandidate(path, other, work, run)
	var ce *CheckError
	if err == nil || !strings.Contains(err.Error(), "core.install.sha256") {
		t.Fatalf("sha256 不匹配必须被拒绝: %v", err)
	}
	if _, ok := err.(*CheckError); !ok {
		t.Fatalf("必须返回契约错误: %T", err)
	}
	_ = ce
	if _, err := PrepareCandidate(path, "abc", work, run); err == nil {
		t.Fatal("非法 sha256 参数必须被拒绝")
	}
}

func TestPrepareCandidateRejectsUnsupportedAndBrokenFiles(t *testing.T) {
	src, work := t.TempDir(), t.TempDir()
	cases := []struct {
		name  string
		bytes []byte
		run   Runner
		want  string
	}{
		{"text", []byte("not a binary at all, just text that is long enough to read"), nil, "不是 ELF"},
		{"x86", fakeCoreBytes(62), versionRunner("sing-box version 1.14.10\n", nil, nil), "架构不是 AArch64"},
		{"version-exec", fakeCoreBytes(emAArch64), versionRunner("", os.ErrPermission, nil), "候选核心校验失败"},
		{"version-parse", fakeCoreBytes(emAArch64), versionRunner("nonsense output", nil, nil), "候选核心校验失败"},
	}
	for _, tc := range cases {
		path := filepath.Join(src, tc.name)
		writeFile(t, path, tc.bytes, 0o644)
		_, err := PrepareCandidate(path, "", work, tc.run)
		if err == nil {
			t.Errorf("%s 必须被拒绝", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s 的错误信息应包含 %q，实际 %v", tc.name, tc.want, err)
		}
	}
	// A symlink candidate is refused even when PrepareCandidate is called directly.
	real := filepath.Join(src, "real")
	writeFile(t, real, fakeCoreBytes(emAArch64), 0o644)
	link := filepath.Join(src, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareCandidate(link, "", work, versionRunner("sing-box version 1.14.10\n", nil, nil)); err == nil {
		t.Fatal("符号链接候选必须被拒绝")
	}
}

func TestPrepareCandidateExtractsArchives(t *testing.T) {
	src, work := t.TempDir(), t.TempDir()
	elf := fakeCoreBytes(emAArch64)
	run := versionRunner("sing-box version 1.14.10\n", nil, nil)

	tgz := filepath.Join(src, "sing-box-1.14.10-linux-arm64.tar.gz")
	writeFile(t, tgz, tarGzBytes(t, [][2]string{
		{"sing-box-1.14.10-linux-arm64/LICENSE", "license text"},
		{"sing-box-1.14.10-linux-arm64/sing-box", string(elf)},
	}), 0o644)
	p, err := PrepareCandidate(tgz, "", work, run)
	if err != nil {
		t.Fatalf("tar.gz 应可安装: %v", err)
	}
	if p.Version != "1.14.10" || p.CoreSHA256 != sha256Hex(elf) {
		t.Fatalf("归档解出的核心信息不符: %+v", p)
	}
	if p.SourceSHA256 == p.CoreSHA256 {
		t.Fatal("归档的源文件摘要应与核心摘要不同")
	}
	p.Cleanup()

	zipped := filepath.Join(src, "sing-box.zip")
	writeFile(t, zipped, zipBytes(t, [][2]string{
		{"README.md", "readme"},
		{"bin/sing-box", string(elf)},
	}), 0o644)
	p, err = PrepareCandidate(zipped, "", work, run)
	if err != nil {
		t.Fatalf("zip 应可安装: %v", err)
	}
	p.Cleanup()

	// A traversal member rejects the whole archive, even when sing-box itself is fine.
	evil := filepath.Join(src, "evil.tar.gz")
	writeFile(t, evil, tarGzBytes(t, [][2]string{
		{"../escape", "x"},
		{"sing-box", string(elf)},
	}), 0o644)
	if _, err := PrepareCandidate(evil, "", work, run); err == nil || !strings.Contains(err.Error(), "不安全路径") {
		t.Fatalf("路径穿越归档必须被拒绝: %v", err)
	}
	// No sing-box member.
	empty := filepath.Join(src, "empty.tar.gz")
	writeFile(t, empty, tarGzBytes(t, [][2]string{{"docs/readme.txt", "x"}}), 0o644)
	if _, err := PrepareCandidate(empty, "", work, run); err == nil || !strings.Contains(err.Error(), "找不到 sing-box") {
		t.Fatalf("缺少 sing-box 的归档必须被拒绝: %v", err)
	}
	// A corrupt archive is reported as an archive problem, never as a core pass.
	corrupt := filepath.Join(src, "corrupt.zip")
	writeFile(t, corrupt, []byte("PK\x03\x04 truncated"), 0o644)
	if _, err := PrepareCandidate(corrupt, "", work, run); err == nil || !strings.Contains(err.Error(), "归档") {
		t.Fatalf("损坏归档必须被拒绝: %v", err)
	}
	// The archive member must still pass the ELF/version validation.
	badMember := filepath.Join(src, "bad.tar.gz")
	script := "#!/bin/sh\n" + strings.Repeat("echo hi\n", 32)
	writeFile(t, badMember, tarGzBytes(t, [][2]string{{"sing-box", script}}), 0o644)
	if _, err := PrepareCandidate(badMember, "", work, run); err == nil || !strings.Contains(err.Error(), "候选核心校验失败") {
		t.Fatalf("归档内的非 ELF 必须被拒绝: %v", err)
	}
}

func TestNormalizeSHA256(t *testing.T) {
	sum := sha256Hex([]byte("x"))
	got, err := NormalizeSHA256(" " + strings.ToUpper(sum) + " ")
	if err != nil || got != sum {
		t.Fatalf("应接受大写并归一化: %q %v", got, err)
	}
	for _, bad := range []string{"", "abc", strings.Repeat("z", 64), sum + "0"} {
		if _, err := NormalizeSHA256(bad); err == nil {
			t.Errorf("%q 应被拒绝", bad)
		}
	}
}
