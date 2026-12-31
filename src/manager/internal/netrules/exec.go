package netrules

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Result is the outcome of one exec (combined stdout+stderr plus exit code).
// A non-zero exit code is data, not an error: probe must distinguish a failed
// query from an empty answer.
type Result struct {
	Out  string
	Code int
}

// Executor runs the fixed system tools. Implementations must never build a
// shell command line: arguments are always passed as an array.
type Executor interface {
	LookPath(name string) (string, error)
	Run(ctx context.Context, path string, args ...string) (Result, error)
}

// XtablesLockWait is the number of seconds every iptables/ip6tables invocation
// waits for the kernel xtables lock (-w N). Android's netd holds that lock
// while switching networks, so an invocation without the wait fails with exit
// code 4 and the affected commit has to be rolled back. The wait is applied in
// XtablesArgs, the single place where an argv is assembled, so every read and
// every write path shares the same guard. The `ip` toolchain never takes the
// xtables lock and is therefore never given -w.
const XtablesLockWait = "5"

// XtablesArgs returns the argv of one command with the lock-wait guard applied.
// Only iptables/ip6tables are touched; every other tool (ip in particular) is
// returned verbatim. An argv that already carries -w is returned unchanged, so
// the guard can never be duplicated.
func XtablesArgs(name string, args []string) []string {
	if name != "iptables" && name != "ip6tables" {
		return args
	}
	for _, a := range args {
		if a == "-w" || strings.HasPrefix(a, "-w") && len(a) > 2 {
			return args
		}
	}
	out := make([]string, 0, len(args)+2)
	out = append(out, "-w", XtablesLockWait)
	return append(out, args...)
}

// isLockTimeout reports whether a command result is the xtables lock timeout:
// exit code 4 is iptables' "another app is currently holding the xtables lock"
// and the message is checked as well because some vendor wrappers only print
// it. A lock timeout is "try again later", never a success and never a reason
// to keep going without the lock.
func isLockTimeout(name string, res Result) bool {
	if name != "iptables" && name != "ip6tables" {
		return false
	}
	if res.Code == 4 {
		return true
	}
	return strings.Contains(res.Out, "xtables lock")
}

// lockTimeoutError marks a command that failed because the xtables lock did
// not become free in time. Callers turn it into a retryable unknown failure:
// nothing is guessed and nothing is reported as applied.
type lockTimeoutError struct{ cmd string }

func (e *lockTimeoutError) Error() string {
	return "等待 xtables 锁超时（-w " + XtablesLockWait + "）: " + e.cmd
}

// isLockTimeoutErr reports whether an error is a lock timeout, either typed or
// already flattened into a message.
func isLockTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	var lt *lockTimeoutError
	if errors.As(err, &lt) {
		return true
	}
	return strings.Contains(err.Error(), lockMarker)
}

// lockMarker is the stable text of lockTimeoutError, used when a detail string
// has already been flattened.
const lockMarker = "等待 xtables 锁超时"

// DefaultBinDirs are the only directories searched for ip/iptables.
var DefaultBinDirs = []string{"/system/bin", "/system/xbin", "/vendor/bin", "/sbin", "/bin", "/usr/bin", "/usr/sbin"}

// RealExecutor executes real binaries from absolute paths.
type RealExecutor struct {
	BinDirs []string
	Timeout time.Duration
}

// NewRealExecutor returns an executor using the fixed tool directories.
func NewRealExecutor(dirs []string) *RealExecutor {
	if len(dirs) == 0 {
		dirs = DefaultBinDirs
	}
	return &RealExecutor{BinDirs: dirs, Timeout: 8 * time.Second}
}

// LookPath resolves a tool inside the fixed directories (never $PATH).
func (r *RealExecutor) LookPath(name string) (string, error) {
	for _, d := range r.BinDirs {
		p := filepath.Join(d, name)
		st, err := os.Stat(p)
		if err != nil || st.IsDir() {
			continue
		}
		if st.Mode().Perm()&0o111 == 0 {
			continue
		}
		return p, nil
	}
	return "", fmt.Errorf("找不到 %s", name)
}

// Run executes one command with a bounded context.
func (r *RealExecutor) Run(ctx context.Context, path string, args ...string) (Result, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, path, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	cmd.Env = []string{"PATH=/system/bin:/system/xbin:/vendor/bin", "LC_ALL=C"}
	err := cmd.Run()
	res := Result{Out: buf.String()}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.Code = ee.ExitCode()
			return res, nil
		}
		return res, err
	}
	return res, nil
}
