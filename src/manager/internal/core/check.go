// Package core validates the user-provided sing-box binary and supervises the
// single core process through exec.Command + cmd.Wait (never PID polling).
package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ELF constants for the required AArch64 target.
const (
	elfMagic0   = 0x7f
	elfMagic1   = 'E'
	elfMagic2   = 'L'
	elfMagic3   = 'F'
	elfClass64  = 2
	elfData2LSB = 1
	emAArch64   = 183
)

// Info is the verified state of the core binary.
type Info struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	// VersionKnown is false when the file is a valid executable AArch64 ELF but
	// `version` could not be run or produced no parsable version. File validity,
	// ABI compatibility and version discovery are three separate outcomes.
	VersionKnown bool   `json:"version_known"`
	Size         int64  `json:"size"`
	ModTime      int64  `json:"mod_time"`
	Mode         string `json:"mode"`
	ELF          string `json:"elf"`
	SHA256       string `json:"sha256"`
	Checked      bool   `json:"checked"`
}

// VersionTimeout bounds the short `version` probe Inspect runs once the file
// itself has been validated, so a wedged binary cannot hang a status command.
const VersionTimeout = 5 * time.Second

// versionCause explains why a version probe produced nothing.
const (
	versionCauseNone  = ""
	versionCauseExec  = "exec"
	versionCauseParse = "parse"
)

// CheckCodeFailed is the stable error code reported for a rejected config, so
// that sing-box output (which may quote node credentials) never reaches a log,
// the state file or the terminal.
const CheckCodeFailed = "E_CORE_CHECK"

// CheckError carries the CLI error shape for core validation. ExitCode and Line
// expose the only details taken from `sing-box check`: the exit status and the
// config line number, never the message text.
type CheckError struct {
	Stage     string `json:"stage"`
	Cause     string `json:"cause"`
	Hint      string `json:"hint"`
	Retryable bool   `json:"retryable"`
	Permanent bool   `json:"permanent"`
	Code      string `json:"code,omitempty"`
	ExitCode  int    `json:"exit_code,omitempty"`
	Line      int    `json:"line,omitempty"`
}

func (e *CheckError) Error() string { return e.Stage + ": " + e.Cause }

func permanent(stage, cause, hint string) *CheckError {
	return &CheckError{Stage: stage, Cause: cause, Hint: hint, Permanent: true}
}

// Runner runs the core binary (replaceable in tests).
type Runner func(ctx context.Context, path string, args ...string) (string, error)

// Options configures Check.
type Options struct {
	DataRoot string
	Config   string
	Run      Runner
	SkipRun  bool
}

var versionRe = regexp.MustCompile(`([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})`)

// Inspect validates the file and, once the file itself is proven to be an
// executable ELF64 little-endian AArch64 binary, runs `version` with a short
// timeout to fill Version. A binary that cannot report a version is still a
// valid file: Version stays empty and VersionKnown is false, so "executable",
// "ABI compatible" and "version unknown" stay three separate answers.
func Inspect(path string) (*Info, error) {
	info, _, err := inspect(path, defaultRunner)
	return info, err
}

// InspectWith is Inspect with an injected runner (tests).
func InspectWith(path string, opts Options) (*Info, error) {
	run := opts.Run
	if run == nil {
		run = defaultRunner
	}
	info, _, err := inspect(path, run)
	return info, err
}

// inspectFile validates the file itself: parent directory, symlinks, regular
// file, ELF64 little-endian EM_AARCH64 and the executable bit. It never runs
// the binary.
func inspectFile(path string) (*Info, error) {
	if !filepath.IsAbs(path) {
		return nil, permanent("core.inspect", "核心路径必须是绝对路径", "使用 /data/adb/sing-box/bin/sing-box")
	}
	dir := filepath.Dir(path)
	din, err := os.Lstat(dir)
	if err != nil {
		return nil, permanent("core.inspect", "核心父目录不可访问", "确认 /data/adb/sing-box/bin 存在")
	}
	if din.Mode()&os.ModeSymlink != 0 {
		return nil, permanent("core.inspect", "核心父目录是符号链接，拒绝执行", "把核心放到真实目录 /data/adb/sing-box/bin")
	}
	if !din.IsDir() {
		return nil, permanent("core.inspect", "核心父目录不是目录", "把核心放到 /data/adb/sing-box/bin")
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, permanent("core.inspect", "核心不存在", "手动把官方 sing-box 放到 /data/adb/sing-box/bin/sing-box")
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, permanent("core.inspect", "核心是符号链接，拒绝执行", "换成普通文件")
	}
	if !st.Mode().IsRegular() {
		return nil, permanent("core.inspect", "核心不是普通文件", "换成普通文件")
	}
	if st.Size() == 0 {
		return nil, permanent("core.inspect", "核心文件为空", "重新放置完整二进制")
	}
	if st.Mode().Perm()&0o111 == 0 {
		return nil, permanent("core.inspect", "核心没有执行权限", "chmod 0700 /data/adb/sing-box/bin/sing-box")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, permanent("core.inspect", "核心不可读", "检查文件权限")
	}
	defer f.Close()
	hdr := make([]byte, 64)
	if _, err := f.Read(hdr); err != nil {
		return nil, permanent("core.inspect", "无法读取 ELF 头", "重新放置完整二进制")
	}
	if hdr[0] != elfMagic0 || hdr[1] != elfMagic1 || hdr[2] != elfMagic2 || hdr[3] != elfMagic3 {
		return nil, permanent("core.inspect", "核心不是 ELF 文件", "使用官方 sing-box Android arm64 二进制")
	}
	if hdr[4] != elfClass64 || hdr[5] != elfData2LSB {
		return nil, permanent("core.inspect", "核心不是 ELF64 小端", "使用官方 sing-box Android arm64 二进制")
	}
	machine := binary.LittleEndian.Uint16(hdr[18:20])
	if machine != emAArch64 {
		return nil, permanent("core.inspect", fmt.Sprintf("核心架构不是 AArch64（e_machine=%d）", machine), "使用官方 sing-box Android arm64 二进制")
	}
	etype := binary.LittleEndian.Uint16(hdr[16:18])
	if etype != 2 && etype != 3 {
		return nil, permanent("core.inspect", "核心 ELF 类型不是可执行文件", "使用官方 sing-box Android arm64 二进制")
	}
	sum := sha256.New()
	if _, err := f.Seek(0, 0); err != nil {
		return nil, permanent("core.inspect", "无法读取核心", "重新放置完整二进制")
	}
	if _, err := io.Copy(sum, f); err != nil {
		return nil, permanent("core.inspect", "读取核心失败", "重新放置完整二进制")
	}
	return &Info{
		Path:    path,
		Size:    st.Size(),
		ModTime: st.ModTime().Unix(),
		Mode:    st.Mode().String(),
		ELF:     "ELF64 LSB AArch64",
		SHA256:  hex.EncodeToString(sum.Sum(nil)),
	}, nil
}

// inspect validates the file and then probes the version. The returned cause is
// empty when a version was found, and otherwise explains why there is none; it
// is never an error, because an unreadable version does not invalidate the file.
func inspect(path string, run Runner) (*Info, string, error) {
	info, err := inspectFile(path)
	if err != nil {
		return nil, versionCauseNone, err
	}
	if run == nil {
		run = defaultRunner
	}
	ctx, cancel := context.WithTimeout(context.Background(), VersionTimeout)
	defer cancel()
	out, err := run(ctx, path, "version")
	if err != nil {
		return info, versionCauseExec, nil
	}
	if v := ParseVersion(firstNonEmptyLine(out)); v != "" {
		info.Version = v
		info.VersionKnown = true
		return info, versionCauseNone, nil
	}
	return info, versionCauseParse, nil
}

// firstNonEmptyLine returns the first line of a command output that carries
// text, so "sing-box version 1.14.10" is picked from "version" output without
// depending on the trailing environment block.
func firstNonEmptyLine(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			return s
		}
	}
	return ""
}

func defaultRunner(ctx context.Context, path string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	cmd.Env = []string{"PATH=/system/bin:/system/xbin:/vendor/bin", "HOME=" + filepath.Dir(filepath.Dir(path))}
	err := cmd.Run()
	return buf.String(), err
}

// Check validates the file and, unless skipped, runs `check`. The `version`
// probe is shared with Inspect, so one check never executes `version` twice.
func Check(path string, opts Options) (*Info, error) {
	run := opts.Run
	if run == nil {
		run = defaultRunner
	}
	info, cause, err := inspect(path, run)
	if err != nil {
		return nil, err
	}
	if opts.SkipRun {
		return info, nil
	}
	switch cause {
	case versionCauseExec:
		return nil, permanent("core.version", "核心无法执行 version（可能不是本机 ABI 或缺少执行权限）", "重新放置官方 arm64 核心")
	case versionCauseParse:
		return nil, permanent("core.version", "无法解析核心版本输出", "确认放置的是官方 sing-box")
	}
	if opts.Config == "" {
		return info, nil
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel2()
	args := []string{"check"}
	if opts.DataRoot != "" {
		args = append(args, "-D", opts.DataRoot)
	}
	args = append(args, "-c", opts.Config)
	out, err := run(ctx2, path, args...)
	if err != nil {
		code := exitCodeOf(err)
		line := failureLine(out)
		summary := CheckFailureSummary(code, line)
		return nil, &CheckError{
			Stage: "core.check", Cause: summary, Hint: "检查协议、字段与 tag；旧配置未更改",
			Permanent: true, Code: CheckCodeFailed, ExitCode: code, Line: line,
		}
	}
	info.Checked = true
	return info, nil
}

var lineRe = regexp.MustCompile(`(?i)\bline[ =:]+([0-9]{1,6})\b`)

// failureLine extracts only the config line number from check output.
func failureLine(out string) int {
	if m := lineRe.FindStringSubmatch(out); m != nil {
		if v, err := strconv.Atoi(m[1]); err == nil {
			return v
		}
	}
	return 0
}

// exitCodeOf reads the exit status from a runner error.
func exitCodeOf(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if code := ee.ExitCode(); code != 0 {
			return code
		}
	}
	// Runners in tests return plain errors like "exit status 2".
	if m := regexp.MustCompile(`exit status ([0-9]{1,3})`).FindStringSubmatch(err.Error()); m != nil {
		if v, aerr := strconv.Atoi(m[1]); aerr == nil {
			return v
		}
	}
	return 1
}

// CheckFailureSummary is the only representation of a failed check that may be
// logged, stored or printed: a stable code, the exit status and the line number.
func CheckFailureSummary(code, line int) string {
	if line > 0 {
		return fmt.Sprintf("sing-box check 未通过（%s exit=%d line=%d）", CheckCodeFailed, code, line)
	}
	return fmt.Sprintf("sing-box check 未通过（%s exit=%d）", CheckCodeFailed, code)
}

// CheckFailureLog is the log form of a failed check.
func CheckFailureLog(code, line int) string {
	if line > 0 {
		return fmt.Sprintf("check failed: exit=%d line=%d", code, line)
	}
	return fmt.Sprintf("check failed: exit=%d", code)
}

// ParseVersion extracts a sing-box version from command output.
func ParseVersion(out string) string {
	if m := versionRe.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// StartTicks reads the process start time (field 22 of /proc/<pid>/stat).
func StartTicks(procRoot string, pid int) uint64 {
	if pid <= 0 {
		return 0
	}
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0
	}
	s := string(data)
	idx := strings.LastIndex(s, ")")
	if idx < 0 || idx+2 >= len(s) {
		return 0
	}
	fields := strings.Fields(s[idx+2:])
	// Field 3 is state, so field 22 sits at index 19 here.
	if len(fields) < 20 {
		return 0
	}
	v, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0
	}
	return v
}

// AsCheckError converts any error into the CLI error shape.
func AsCheckError(err error) *CheckError {
	var ce *CheckError
	if errors.As(err, &ce) {
		return ce
	}
	return &CheckError{Stage: "core", Cause: err.Error(), Hint: "重新运行 core-check", Retryable: false, Permanent: true}
}
