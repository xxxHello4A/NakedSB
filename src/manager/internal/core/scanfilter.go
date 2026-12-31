// Candidate name/magic filters for the local core scan (core-list). The scan
// only surfaces things a user can actually install: a sing-box release archive
// for Android/ARM64 (or an unspecified architecture), or an unpacked sing-box
// AArch64 ELF binary. Everything else in Download / /data/local/tmp is noise
// (logs, unrelated zips, APKs, random tools) and is left out.
//
// ResolveCandidate is intentionally NOT filtered: a manual `sb core-install
// <name>` still works for any safe top-level file, this only keeps the UI list
// and `sb core-list` tidy.
package core

import (
	"encoding/binary"
	"io"
	"os"
	"strings"
)

// Platform tokens that can never be an Android ARM64 core. Matched as whole
// tokens separated by '-', '_' or '.' (and "x86_64" also after separator
// normalisation, which turns it into "x86-64").
var foreignPlatforms = map[string]bool{
	"windows": true, "win": true, "darwin": true, "macos": true, "mac": true, "osx": true,
	"ios": true, "freebsd": true, "openbsd": true, "netbsd": true,
}

// Architecture tokens that are not ARM64 (anything 32-bit ARM, x86, mips, ppc,
// riscv, loong, s390).
var foreignArchs = map[string]bool{
	"amd64": true, "x86": true, "x86-64": true, "386": true, "i386": true, "i686": true,
	"arm": true, "armv5": true, "armv6": true, "armv7": true, "armhf": true, "armel": true,
	"mips": true, "mips64": true, "mipsle": true, "mips64le": true,
	"riscv64": true, "loong64": true, "ppc64": true, "ppc64le": true, "s390x": true,
}

// normTokens wraps a name in '-' with '_' and '.' normalised to '-', so a word
// match is a plain substring test against "-word-".
func normTokens(name string) string {
	return "-" + strings.NewReplacer("_", "-", ".", "-").Replace(strings.ToLower(name)) + "-"
}

func hasForeignPlatform(name string) bool {
	norm := normTokens(name)
	for tok := range foreignPlatforms {
		if strings.Contains(norm, "-"+tok+"-") {
			return true
		}
	}
	return false
}

func hasForeignArch(name string) bool {
	norm := normTokens(name)
	for tok := range foreignArchs {
		if strings.Contains(norm, "-"+tok+"-") {
			return true
		}
	}
	return false
}

// Suffixes that name a text/package artifact rather than a runnable binary.
var nonBinarySuffixes = []string{
	".tar.gz", ".tgz", ".zip", ".apk", ".jar", ".deb", ".rpm",
	".log", ".txt", ".out", ".json", ".yaml", ".yml", ".sha256", ".md", ".sh",
}

// isCoreArchiveName reports whether name looks like a sing-box release archive
// for a compatible target: a .tar.gz/.tgz/.zip whose base name is sing-box
// (optionally followed by a version/target) and does not name another platform
// or architecture.
func isCoreArchiveName(name string) bool {
	lower := strings.ToLower(name)
	base := ""
	switch {
	case strings.HasSuffix(lower, ".tar.gz"):
		base = strings.TrimSuffix(lower, ".tar.gz")
	case strings.HasSuffix(lower, ".tgz"):
		base = strings.TrimSuffix(lower, ".tgz")
	case strings.HasSuffix(lower, ".zip"):
		base = strings.TrimSuffix(lower, ".zip")
	default:
		return false
	}
	if base != "sing-box" &&
		!strings.HasPrefix(base, "sing-box-") &&
		!strings.HasPrefix(base, "sing-box_") &&
		!strings.HasPrefix(base, "sing-box.") {
		return false
	}
	return !hasForeignPlatform(base) && !hasForeignArch(base)
}

// isCoreRelatedName reports whether name is recognisably a sing-box download
// that the user may have picked by mistake (wrong platform, wrong arch, an
// APK of the GUI client, a broken archive...). Such files are never listed as
// candidates, but the scan reports them with a short reason so a user staring
// at an empty list knows the scan did look and why the file was refused.
// Unrelated noise (logs, other apps' zips, random ELF tools) is NOT "related".
func isCoreRelatedName(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "sing-box") {
		return true
	}
	return strings.HasPrefix(lower, "sfa-") && strings.HasSuffix(lower, ".apk")
}

// skipReason explains why a related, not-installable file was skipped. The
// order matters: an APK for android-arm64 is still a client package, not a core.
func skipReason(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".apk"):
		return "这是客户端 APK，请下载 android-arm64.tar.gz 核心压缩包"
	case strings.HasSuffix(lower, ".deb"), strings.HasSuffix(lower, ".rpm"):
		return "这是 Linux 发行版安装包，请下载 android-arm64.tar.gz 核心压缩包"
	}
	if hasForeignPlatform(name) {
		return "平台不匹配，请下载 android-arm64 版本"
	}
	if hasForeignArch(name) {
		return "架构不匹配，请下载 android-arm64 版本"
	}
	if archiveKind(name) != "" {
		return "压缩包格式无效或文件已损坏，请重新下载"
	}
	if isCoreBinaryName(name) {
		return "不是有效的 Android ARM64 可执行文件"
	}
	return "不是可安装的核心文件（仅支持 sing-box 压缩包或 AArch64 二进制）"
}

// isCoreBinaryName reports whether name looks like an unpacked sing-box binary:
// `sing-box`, `sing-box-*` or `sing-box_*`, and not one of the obvious text or
// archive suffixes.
func isCoreBinaryName(name string) bool {
	lower := strings.ToLower(name)
	if lower != "sing-box" && !strings.HasPrefix(lower, "sing-box-") && !strings.HasPrefix(lower, "sing-box_") {
		return false
	}
	for _, suf := range nonBinarySuffixes {
		if strings.HasSuffix(lower, suf) {
			return false
		}
	}
	return true
}

// archiveMagicOK checks that the file content matches the archive type its
// name promises: gzip (0x1f 0x8b) for .tar.gz/.tgz, ZIP local header for .zip.
func archiveMagicOK(name, full string) bool {
	f, err := os.Open(full)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [4]byte
	n, _ := io.ReadFull(f, hdr[:])
	kind := archiveKind(name)
	switch kind {
	case "tgz":
		return n >= 2 && hdr[0] == 0x1f && hdr[1] == 0x8b
	case "zip":
		return n >= 4 && hdr[0] == 'P' && hdr[1] == 'K' && hdr[2] == 3 && hdr[3] == 4
	}
	return false
}

// isAArch64ELFFile reads only the 20-byte ELF header (no execution, no hashing)
// and reports whether it is a little-endian ELF64 executable/shared object for
// EM_AARCH64.
func isAArch64ELFFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [20]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	if hdr[0] != elfMagic0 || hdr[1] != elfMagic1 || hdr[2] != elfMagic2 || hdr[3] != elfMagic3 {
		return false
	}
	if hdr[4] != elfClass64 || hdr[5] != elfData2LSB {
		return false
	}
	etype := binary.LittleEndian.Uint16(hdr[16:18])
	if etype != 2 && etype != 3 { // ET_EXEC / ET_DYN
		return false
	}
	return binary.LittleEndian.Uint16(hdr[18:20]) == emAArch64
}
