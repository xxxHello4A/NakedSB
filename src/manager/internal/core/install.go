// Local core candidates: listing the two fixed download directories and turning
// one of them into a validated core. Everything here is read-only with respect
// to the managed installation: a candidate is copied into a private temporary
// directory and validated there (ELF64 LSB AArch64 + a working `version`), so a
// rejected file can never touch the running core.
package core

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Candidate kinds reported by core-list.
const (
	KindBinary  = "binary"
	KindArchive = "archive"
	KindOther   = "other"
)

// Limits of one install. A candidate (or a member of an archive) larger than
// this is refused instead of being buffered in memory.
const (
	MaxCoreInputBytes   = 128 << 20
	MaxCoreExtractBytes = 128 << 20
	// CoreFileName is the only file name an archive may contribute.
	CoreFileName = "sing-box"
	// maxCandidatesPerDir bounds one directory listing.
	maxCandidatesPerDir = 200
	maxArchiveEntries   = 4096
)

// Candidate is one top-level regular file of a scan directory.
type Candidate struct {
	Dir   string `json:"dir"`
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
	Kind  string `json:"kind"`
}

// SkippedItem is a sing-box related file the scan refused (wrong platform or
// architecture, client APK, broken archive...). It is never selectable or
// installable; it only carries a short reason so the UI can tell the user why
// an obvious sing-box download did not show up as a candidate.
type SkippedItem struct {
	Dir    string `json:"dir"`
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// List is the `sb core-list` document. Dirs is the fixed scan order, so a
// dirIndex in `sb core-install <dirIndex>/<name>` is an index into it.
type List struct {
	Dirs    []string      `json:"dirs"`
	Items   []Candidate   `json:"items"`
	Skipped []SkippedItem `json:"skipped,omitempty"`
}

// Prepared is a validated core image ready to be installed.
type Prepared struct {
	// Path is the private temporary file the core was validated at (0755).
	Path string `json:"-"`
	// SourceSHA256 is the digest of the candidate file as it was found, which
	// is what `sb core-install <name> <sha256>` compares against.
	SourceSHA256 string `json:"source_sha256"`
	// CoreSHA256 is the digest of the executable that will be installed (the
	// same as SourceSHA256 for a plain ELF candidate).
	CoreSHA256 string `json:"core_sha256"`
	Version    string `json:"version"`
	Size       int64  `json:"size"`
	Info       *Info  `json:"info"`
	dir        string
	cleanupOK  bool
}

// Cleanup removes the private validation directory.
func (p *Prepared) Cleanup() {
	if p != nil && p.dir != "" && !p.cleanupOK {
		p.cleanupOK = true
		_ = os.RemoveAll(p.dir)
	}
}

func badInstall(stage, cause, hint string) *CheckError {
	return &CheckError{Stage: stage, Cause: cause, Hint: hint, Permanent: true}
}

// safeEntryName accepts a plain file name that can safely be joined to one of
// the fixed scan directories: no separator, no traversal, no whitespace or
// control characters and no hidden dot files.
func safeEntryName(name string) bool {
	if name == "" || len(name) > 200 {
		return false
	}
	if name == "." || name == ".." || strings.HasPrefix(name, ".") {
		return false
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, "/\\") {
		return false
	}
	for _, r := range name {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// archiveKind maps a file name to the archive type it names.
func archiveKind(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return "tgz"
	case strings.HasSuffix(lower, ".zip"):
		return "zip"
	}
	return ""
}

// classifyBytes reports the type of a candidate from its leading bytes. Callers
// that already hold the file content (PrepareCandidate) use it directly, so the
// file is read exactly once and cannot change between the digest and the
// classification (no second open, no TOCTOU window).
func classifyBytes(data []byte) string {
	hdr := data
	if len(hdr) > 4 {
		hdr = hdr[:4]
	}
	switch {
	case len(hdr) >= 4 && hdr[0] == elfMagic0 && hdr[1] == elfMagic1 && hdr[2] == elfMagic2 && hdr[3] == elfMagic3:
		return "elf"
	case len(hdr) >= 4 && hdr[0] == 'P' && hdr[1] == 'K' && hdr[2] == 3 && hdr[3] == 4:
		return "zip"
	case len(hdr) >= 2 && hdr[0] == 0x1f && hdr[1] == 0x8b:
		return "tgz"
	}
	return KindOther
}

// maxScanEntriesPerDir caps how many directory entries one scan walks through,
// so an enormous folder cannot stall core-list. The per-directory candidate
// limit (maxCandidatesPerDir) only counts entries that pass the filters, so a
// cluttered Download folder cannot push a real sing-box archive out of the list.
const maxScanEntriesPerDir = 2000

// maxSkippedPerScan bounds the "skipped sing-box files" hint so one messy
// directory cannot flood the UI.
const maxSkippedPerScan = 10

// ScanCandidates lists installable sing-box core candidates among the top-level
// regular files of the given directories. Only two kinds are surfaced:
//
//   - KindArchive: a sing-box release archive name (.tar.gz/.tgz/.zip, Android
//     or unspecified target - other platforms/architectures are dropped) whose
//     content actually starts with the matching archive magic;
//   - KindBinary: sing-box / sing-box-* / sing-box_** named file whose header is
//     a real ELF64 little-endian AArch64 executable.
//
// Everything else is never a candidate. Unrelated noise (logs, other apps'
// zips/APKs, random ELF tools) is silently ignored; a file that is recognisably
// a sing-box download but not installable (wrong platform or architecture,
// SFA client APK, broken archive, non-AArch64 ELF...) is reported once in
// Skipped with a short reason, so an empty list can explain itself. Symlinks
// and directories are never listed (and never followed), hidden files are
// skipped and an unreadable directory simply contributes nothing.
func ScanCandidates(dirs []string) List {
	out := List{Dirs: append([]string(nil), dirs...), Items: []Candidate{}}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		sort.Strings(names)
		added := 0
		for i, name := range names {
			if added >= maxCandidatesPerDir || i >= maxScanEntriesPerDir {
				break
			}
			if !safeEntryName(name) {
				continue
			}
			// Name filter first: zero I/O for the noise in Download folders.
			kind := ""
			switch {
			case isCoreArchiveName(name):
				kind = KindArchive
			case isCoreBinaryName(name):
				kind = KindBinary
			}
			related := isCoreRelatedName(name)
			if kind == "" && !related {
				continue // unrelated noise: silently ignored
			}
			// skip records a related-but-refused file (bounded), never a candidate.
			skip := func(reason string) {
				if len(out.Skipped) < maxSkippedPerScan {
					out.Skipped = append(out.Skipped, SkippedItem{Dir: dir, Name: name, Reason: reason})
				}
			}
			full := filepath.Join(dir, name)
			// Lstat, not Stat: a symlink is never a candidate.
			info, err := os.Lstat(full)
			if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				continue
			}
			if info.Size() > MaxCoreInputBytes {
				skip("文件超过 128 MB，不是可用的核心文件")
				continue
			}
			// Content must match what the name promises: archive magic, or an
			// AArch64 ELF header. Header only - never executes, never hashes.
			if kind == KindArchive {
				if !archiveMagicOK(name, full) {
					skip(skipReason(name))
					continue
				}
			} else if kind == KindBinary {
				if !isAArch64ELFFile(full) {
					skip(skipReason(name))
					continue
				}
			} else {
				// A sing-box related name that is neither a compatible archive
				// nor a binary name: wrong platform/arch, APK, .sha256, ...
				skip(skipReason(name))
				continue
			}
			out.Items = append(out.Items, Candidate{
				Dir: dir, Name: name, Size: info.Size(), MTime: info.ModTime().Unix(),
				Kind: kind,
			})
			added++
		}
	}
	return out
}

// ResolveCandidate maps a core-install argument to one candidate file. The
// argument is either a bare basename (searched in dirs order) or
// `<dirIndex>/<basename>` where dirIndex indexes dirs. Anything else - a path,
// `..`, whitespace, a symlink - is refused before the filesystem is touched.
func ResolveCandidate(dirs []string, arg string) (string, error) {
	if arg == "" {
		return "", badInstall("core.install", "缺少核心文件名", "执行 sb core-list 查看可选文件")
	}
	for _, r := range arg {
		if r <= 0x20 || r == 0x7f {
			return "", badInstall("core.install", "参数不能包含空白或控制字符", "只传 core-list 显示的文件名")
		}
	}
	if strings.Contains(arg, "..") || strings.HasPrefix(arg, "/") || strings.ContainsAny(arg, "\\:") {
		return "", badInstall("core.install", "文件名不合法：不接受路径与上级目录", "只传 core-list 显示的文件名或 <目录序号>/<文件名>")
	}
	parts := strings.Split(arg, "/")
	var name string
	var search []string
	switch len(parts) {
	case 1:
		name = parts[0]
		search = dirs
	case 2:
		name = parts[1]
		idx := -1
		if _, err := fmt.Sscanf(parts[0], "%d", &idx); err != nil || parts[0] != fmt.Sprint(idx) {
			return "", badInstall("core.install", "目录序号不合法", "使用 core-list 的 dirs 序号：0 或 1")
		}
		if idx < 0 || idx >= len(dirs) {
			return "", badInstall("core.install", "目录序号超出范围", "执行 sb core-list 查看 dirs 与序号")
		}
		search = []string{dirs[idx]}
	default:
		return "", badInstall("core.install", "文件名不合法：不接受多级路径", "只传 core-list 显示的文件名或 <目录序号>/<文件名>")
	}
	if !safeEntryName(name) {
		return "", badInstall("core.install", "文件名不合法", "只传 core-list 显示的文件名")
	}
	for _, dir := range search {
		full := filepath.Join(dir, name)
		info, err := os.Lstat(full)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", badInstall("core.install", "候选文件是符号链接，已拒绝", "把真实的普通文件放到 /sdcard/Download 或 /data/local/tmp")
		}
		if !info.Mode().IsRegular() {
			return "", badInstall("core.install", "候选不是普通文件", "选择 core-list 显示的文件")
		}
		if info.Size() <= 0 {
			return "", badInstall("core.install", "候选文件为空", "重新下载完整文件")
		}
		if info.Size() > MaxCoreInputBytes {
			return "", badInstall("core.install", "候选文件超过 128 MiB 上限", "放入官方未压缩的核心或更小的归档")
		}
		return full, nil
	}
	return "", badInstall("core.install", "在受支持的目录中找不到该文件", "只支持 /sdcard/Download 与 /data/local/tmp 顶层文件")
}

// NormalizeSHA256 validates an optional expected digest argument.
func NormalizeSHA256(s string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(s))
	if len(v) != 64 {
		return "", badInstall("core.install.sha256", "SHA-256 必须是 64 位十六进制", "留空表示不校验，或填写完整 sha256")
	}
	if _, err := hex.DecodeString(v); err != nil {
		return "", badInstall("core.install.sha256", "SHA-256 必须是 64 位十六进制", "留空表示不校验，或填写完整 sha256")
	}
	return v, nil
}

// readCandidate reads a candidate file once, refusing anything that is not a
// regular file of bounded size or that changed underneath the read.
func readCandidate(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, badInstall("core.install", "候选文件不可访问", "重新执行 sb core-list 选择文件")
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, badInstall("core.install", "候选文件不是普通文件", "选择 core-list 显示的文件")
	}
	if before.Size() <= 0 || before.Size() > MaxCoreInputBytes {
		return nil, badInstall("core.install", "候选文件大小不在允许范围（1 字节..128 MiB）", "重新下载完整文件")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, badInstall("core.install", "候选文件不可读", "检查文件权限")
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, badInstall("core.install", "候选文件在读取前发生变化", "重新执行 sb core-install")
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxCoreInputBytes+1))
	if err != nil {
		return nil, badInstall("core.install", "读取候选文件失败", "重新复制文件后重试")
	}
	if len(data) == 0 || int64(len(data)) > MaxCoreInputBytes {
		return nil, badInstall("core.install", "候选文件大小不在允许范围（1 字节..128 MiB）", "重新下载完整文件")
	}
	return data, nil
}

// safeArchiveEntry accepts relative archive member names only. Absolute paths,
// backslashes and any `..` segment reject the whole archive.
func safeArchiveEntry(name string) bool {
	if name == "" || strings.ContainsRune(name, 0) || strings.Contains(name, "\\") {
		return false
	}
	if strings.HasPrefix(name, "/") || filepath.IsAbs(name) {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return false
		}
	}
	clean := path.Clean(name)
	return clean != "." && clean != ".." && !strings.HasPrefix(clean, "../")
}

// pickCoreEntry chooses the shallowest member named sing-box.
func pickCoreEntry(names []string) string {
	best := ""
	for _, n := range names {
		if path.Base(n) != CoreFileName {
			continue
		}
		if best == "" || shallower(n, best) {
			best = n
		}
	}
	return best
}

func shallower(a, b string) bool {
	da, db := strings.Count(a, "/"), strings.Count(b, "/")
	if da != db {
		return da < db
	}
	return a < b
}

// ExtractCore locates the sing-box executable inside an archive. It returns the
// bytes of the chosen member; member sizes are bounded before anything is
// decompressed and every member name is checked for path traversal.
func extractCore(kind string, data []byte) ([]byte, error) {
	switch kind {
	case "zip":
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, badInstall("core.install.archive", "归档无法解析（不是有效 zip）", "重新下载 .zip 或改用未压缩的 ELF")
		}
		if len(zr.File) > maxArchiveEntries {
			return nil, badInstall("core.install.archive", "归档条目过多，已拒绝", "使用只包含 sing-box 的归档")
		}
		var names []string
		var total int64
		byName := map[string]*zip.File{}
		for _, f := range zr.File {
			if !safeArchiveEntry(f.Name) {
				return nil, badInstall("core.install.archive", "归档包含不安全路径（绝对路径或 ..），已拒绝", "重新打包后再试")
			}
			if f.FileInfo().IsDir() || !f.FileInfo().Mode().IsRegular() {
				continue
			}
			total += int64(f.UncompressedSize64)
			if total > MaxCoreExtractBytes || f.UncompressedSize64 > MaxCoreInputBytes {
				return nil, badInstall("core.install.archive", "归档解压后超过 128 MiB 上限", "使用只包含 sing-box 的归档")
			}
			names = append(names, f.Name)
			byName[f.Name] = f
		}
		picked := pickCoreEntry(names)
		chosen := byName[picked]
		if chosen == nil {
			return nil, badInstall("core.install.archive", "归档中找不到 sing-box 可执行文件", "使用官方包含 sing-box 的归档")
		}
		rc, err := chosen.Open()
		if err != nil {
			return nil, badInstall("core.install.archive", "无法读取归档中的 sing-box", "重新下载归档")
		}
		defer rc.Close()
		body, err := io.ReadAll(io.LimitReader(rc, MaxCoreInputBytes+1))
		if err != nil || len(body) == 0 || int64(len(body)) > MaxCoreInputBytes {
			return nil, badInstall("core.install.archive", "读取归档中的 sing-box 失败", "重新下载归档")
		}
		return body, nil
	case "tgz":
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, badInstall("core.install.archive", "归档无法解析（不是有效 gzip）", "重新下载 .tar.gz 或改用未压缩的 ELF")
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		var total int64
		entries := 0
		var chosen []byte
		bestName := ""
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, badInstall("core.install.archive", "归档无法解析（tar 读取失败）", "重新下载 .tar.gz")
			}
			entries++
			if entries > maxArchiveEntries {
				return nil, badInstall("core.install.archive", "归档条目过多，已拒绝", "使用只包含 sing-box 的归档")
			}
			if !safeArchiveEntry(hdr.Name) {
				return nil, badInstall("core.install.archive", "归档包含不安全路径（绝对路径或 ..），已拒绝", "重新打包后再试")
			}
			if hdr.Typeflag != tar.TypeReg {
				continue
			}
			total += hdr.Size
			if total > MaxCoreExtractBytes || hdr.Size > MaxCoreInputBytes {
				return nil, badInstall("core.install.archive", "归档解压后超过 128 MiB 上限", "使用只包含 sing-box 的归档")
			}
			if path.Base(hdr.Name) != CoreFileName {
				continue
			}
			if bestName != "" && !shallower(hdr.Name, bestName) {
				continue
			}
			body, err := io.ReadAll(io.LimitReader(tr, MaxCoreInputBytes+1))
			if err != nil || len(body) == 0 || int64(len(body)) > MaxCoreInputBytes {
				return nil, badInstall("core.install.archive", "读取归档中的 sing-box 失败", "重新下载归档")
			}
			chosen, bestName = body, hdr.Name
		}
		if chosen == nil {
			return nil, badInstall("core.install.archive", "归档中找不到 sing-box 可执行文件", "使用官方包含 sing-box 的归档")
		}
		return chosen, nil
	}
	return nil, badInstall("core.install.archive", "不支持的归档类型", "只支持 .tar.gz/.tgz 与 .zip")
}

// PrepareCandidate validates one candidate and returns the executable bytes
// ready to install. workDir must be a private directory on the same filesystem
// as the installation (the caller creates it inside run/). The returned
// Prepared holds a temporary copy; Cleanup removes it.
func PrepareCandidate(path, expectSHA, workDir string, run Runner) (*Prepared, error) {
	want := ""
	if strings.TrimSpace(expectSHA) != "" {
		v, err := NormalizeSHA256(expectSHA)
		if err != nil {
			return nil, err
		}
		want = v
	}
	data, err := readCandidate(path)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	source := hex.EncodeToString(sum[:])
	if want != "" && source != want {
		return nil, badInstall("core.install.sha256", "SHA-256 与候选文件不一致", "核对文件内容或留空不校验")
	}
	kind := archiveKind(path)
	if kind == "" {
		// data was read once by readCandidate above: classify the same bytes,
		// never reopen the path (a second open would add a TOCTOU window).
		switch classifyBytes(data) {
		case "elf":
			kind = "elf"
		case "zip":
			kind = "zip"
		case "tgz":
			kind = "tgz"
		default:
			return nil, badInstall("core.install", "候选文件不是 ELF 或受支持的归档（.tar.gz/.tgz/.zip）", "放入官方 sing-box 二进制或归档")
		}
	}
	elf := data
	if kind != "elf" {
		member, xerr := extractCore(kind, data)
		if xerr != nil {
			return nil, xerr
		}
		elf = member
	}
	if len(elf) < 64 {
		return nil, badInstall("core.install.elf", "候选核心文件过小，不是有效 ELF", "使用官方 sing-box Android arm64 二进制")
	}
	dir, err := os.MkdirTemp(workDir, "core-candidate-")
	if err != nil {
		return nil, badInstall("core.install", "无法创建私有校验目录", "检查 run 目录权限")
	}
	out := &Prepared{dir: dir}
	target := filepath.Join(dir, CoreFileName)
	if err := os.WriteFile(target, elf, 0o755); err != nil {
		out.Cleanup()
		return nil, badInstall("core.install", "无法写入候选核心副本", "检查 run 目录权限")
	}
	// Chmod explicitly: WriteFile is masked by the process umask.
	if err := os.Chmod(target, 0o755); err != nil {
		out.Cleanup()
		return nil, badInstall("core.install", "无法设置候选核心副本权限", "检查 run 目录权限")
	}
	info, cerr := Check(target, Options{Run: run})
	if cerr != nil {
		out.Cleanup()
		ce := AsCheckError(cerr)
		return nil, badInstall("core.install.elf", "候选核心校验失败: "+ce.Cause, ce.Hint)
	}
	if !info.VersionKnown || info.Version == "" {
		out.Cleanup()
		return nil, badInstall("core.install.elf", "候选核心无法报告 version，拒绝安装", "使用官方 sing-box Android arm64 二进制")
	}
	coreSum := sha256.Sum256(elf)
	out.Path = target
	out.Info = info
	out.Version = info.Version
	out.Size = int64(len(elf))
	out.SourceSHA256 = source
	out.CoreSHA256 = hex.EncodeToString(coreSum[:])
	return out, nil
}
