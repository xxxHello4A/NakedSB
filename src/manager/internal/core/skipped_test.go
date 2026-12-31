package core

import (
	"os"
	"path/filepath"
	"testing"
)

// Related-but-refused sing-box files are never candidates; they are reported
// once in Skipped with a short Chinese reason. Unrelated noise (logs, other
// apps' archives/APKs/ELF tools) is in neither list.
func TestScanCandidatesReportsSkippedSingBoxFiles(t *testing.T) {
	dir := t.TempDir()
	gz := []byte{0x1f, 0x8b, 0x08, 0x00}
	zp := []byte{'P', 'K', 0x03, 0x04, 0x00, 0x00}
	elf := fakeCoreBytes(emAArch64)
	x86 := fakeCoreBytes(62)

	// Kept as the only real candidate.
	writeFile(t, filepath.Join(dir, "sing-box-legit"), elf, 0o644)
	// Related, refused: must show up in Skipped with the matching reason.
	writeFile(t, filepath.Join(dir, "SFA-1.14.10-arm64-v8a.apk"), zp, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10-arm64-v8a.apk"), zp, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10-linux-amd64.deb"), zp, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10-linux-amd64.rpm"), zp, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10-windows-amd64.zip"), zp, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10-darwin-arm64.tar.gz"), gz, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10-android-armv7.tar.gz"), gz, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-amd64"), x86, 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-broken.tar.gz"), []byte("x"), 0o644)
	writeFile(t, filepath.Join(dir, "sing-box-not-elf"), []byte("not an elf"), 0o644)
	// Unrelated noise: silently ignored, in neither list.
	writeFile(t, filepath.Join(dir, "notes.txt"), []byte("hello"), 0o644)
	writeFile(t, filepath.Join(dir, "app-releaseTest.apk"), zp, 0o644)
	writeFile(t, filepath.Join(dir, "AgyLocale-source.zip"), zp, 0o644)
	writeFile(t, filepath.Join(dir, "sqlite3"), elf, 0o644)

	list := ScanCandidates([]string{dir})
	if len(list.Items) != 1 || list.Items[0].Name != "sing-box-legit" || list.Items[0].Kind != KindBinary {
		t.Fatalf("只应保留 sing-box-legit: %+v", list.Items)
	}
	wantReasons := map[string]string{
		"SFA-1.14.10-arm64-v8a.apk":             "这是客户端 APK，请下载 android-arm64.tar.gz 核心压缩包",
		"sing-box-1.14.10-arm64-v8a.apk":        "这是客户端 APK，请下载 android-arm64.tar.gz 核心压缩包",
		"sing-box-1.14.10-linux-amd64.deb":      "这是 Linux 发行版安装包，请下载 android-arm64.tar.gz 核心压缩包",
		"sing-box-1.14.10-linux-amd64.rpm":      "这是 Linux 发行版安装包，请下载 android-arm64.tar.gz 核心压缩包",
		"sing-box-1.14.10-windows-amd64.zip":    "平台不匹配，请下载 android-arm64 版本",
		"sing-box-1.14.10-darwin-arm64.tar.gz":  "平台不匹配，请下载 android-arm64 版本",
		"sing-box-1.14.10-android-armv7.tar.gz": "架构不匹配，请下载 android-arm64 版本",
		"sing-box-amd64":                        "架构不匹配，请下载 android-arm64 版本",
		"sing-box-broken.tar.gz":                "压缩包格式无效或文件已损坏，请重新下载",
		"sing-box-not-elf":                      "不是有效的 Android ARM64 可执行文件",
	}
	if len(list.Skipped) != len(wantReasons) {
		t.Fatalf("Skipped 数量不符: %+v", list.Skipped)
	}
	got := map[string]string{}
	for _, sk := range list.Skipped {
		got[sk.Name] = sk.Reason
		if sk.Dir != dir {
			t.Errorf("Skipped 条目目录不符: %+v", sk)
		}
	}
	for name, reason := range wantReasons {
		if got[name] != reason {
			t.Errorf("%s 的跳过原因应为 %q，实际 %q", name, reason, got[name])
		}
	}
	for _, noise := range []string{"notes.txt", "app-releaseTest.apk", "AgyLocale-source.zip", "sqlite3"} {
		if _, ok := got[noise]; ok {
			t.Errorf("无关文件 %s 不应出现在 Skipped: %+v", noise, list.Skipped)
		}
		for _, it := range list.Items {
			if it.Name == noise {
				t.Errorf("无关文件 %s 不应出现在 Items", noise)
			}
		}
	}
}

// A messy directory cannot flood the skipped hint: the list is capped, while
// real candidates after the noise are still found.
func TestScanCandidatesSkippedIsBounded(t *testing.T) {
	dir := t.TempDir()
	gz := []byte{0x1f, 0x8b, 0x08, 0x00}
	for i := 0; i < 15; i++ {
		name := "sing-box-1.0." + string(rune('a'+i)) + "-windows-amd64.zip"
		writeFile(t, filepath.Join(dir, name), gz, 0o644)
	}
	writeFile(t, filepath.Join(dir, "sing-box-1.14.10-android-arm64.tar.gz"), gz, 0o644)
	list := ScanCandidates([]string{dir})
	if len(list.Skipped) != maxSkippedPerScan {
		t.Fatalf("Skipped 应封顶 %d: %d", maxSkippedPerScan, len(list.Skipped))
	}
	if len(list.Items) != 1 || list.Items[0].Name != "sing-box-1.14.10-android-arm64.tar.gz" {
		t.Fatalf("真实候选不应被跳过项影响: %+v", list.Items)
	}
}

// Suffix/path safety still applies before anything: a hidden or unsafe name is
// never reported as skipped either.
func TestScanCandidatesSkippedSkipsHiddenAndLinks(t *testing.T) {
	dir := t.TempDir()
	zp := []byte{'P', 'K', 0x03, 0x04, 0x00, 0x00}
	writeFile(t, filepath.Join(dir, "sing-box-windows-amd64.zip"), zp, 0o644)
	if err := os.Symlink(filepath.Join(dir, "sing-box-windows-amd64.zip"), filepath.Join(dir, "sing-box-link.zip")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, ".sing-box-windows.zip"), zp, 0o644)
	list := ScanCandidates([]string{dir})
	if len(list.Skipped) != 1 || list.Skipped[0].Name != "sing-box-windows-amd64.zip" {
		t.Fatalf("只应报告普通文件: %+v", list.Skipped)
	}
}
