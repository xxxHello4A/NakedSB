// Package freezer keeps the resident daemon — and the sing-box core it spawns
// afterwards — out of the Android cached-app freezer (tombstone) cgroup.
//
// Android 11+ freezes every process inside an app's cgroup subtree once the
// user leaves that app. Setsid only detaches the controlling terminal and the
// session; it does not change the caller's cgroup, so a daemon started from a
// WebUI inherits /apps/uid_XXXX/pid_YYYY and silently lands in
// do_freezer_trap() the moment the user switches away, while the iptables
// rules keep redirecting traffic into the frozen core.
//
// Prepare escapes the calling process out of the freezer-relevant hierarchies
// only (cgroup v2 unified root, or the cgroup v1 freezer root when the kernel
// keeps the freezer on v1) and proves the result by reading /proc/self/cgroup
// back. It never touches another pid, never flips cgroup.freeze, never creates
// a file and never writes cpu/blkio/cpuset hierarchies. Any process started
// later inherits the escaped cgroup, so calling Prepare once at the top of the
// daemon entry is enough for the daemon and its core child.
package freezer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// freezerKind names one cgroup hierarchy that can freeze the process. The
// values double as the hierarchy label used in diagnostics.
const (
	kindUnified   = "cgroup v2"
	kindFreezerV1 = "v1 freezer"
)

// Defaults used when Options leaves the location empty.
const (
	// DefaultProcRoot is the procfs mount read for cgroup membership.
	DefaultProcRoot = "/proc"
	// DefaultCgroupRoot is the cgroup v2 unified mount written when mountinfo
	// names no cgroup2 mount.
	DefaultCgroupRoot = "/sys/fs/cgroup"
)

// defaultFreezerRoots are the cgroup v1 freezer mounts seen on Android and
// mainline kernels, tried in order when mountinfo names none.
var defaultFreezerRoots = []string{"/dev/freezer", "/sys/fs/cgroup/freezer"}

// cgroupProcs is the only file Prepare ever writes: writing a pid to a
// hierarchy's root cgroup.procs moves that pid into the root cgroup, which is
// outside every app freezer subtree.
const cgroupProcs = "cgroup.procs"

// Options injects the filesystem view Prepare works on. The zero value targets
// the real system: /proc, the roots discovered from mountinfo (/sys/fs/cgroup
// as fallback) and the calling process. Every read, write and stat goes through
// these hooks, so tests run against isolated directories and can never reach
// /sys, /dev or a real Android cgroup.
//
// CgroupRoot and FreezerRoots, when set, replace the built-in fallbacks; mount
// points discovered from mountinfo are always considered first.
type Options struct {
	// ProcRoot is the procfs mount to read (default /proc).
	ProcRoot string
	// CgroupRoot overrides the cgroup v2 unified root (default /sys/fs/cgroup).
	CgroupRoot string
	// FreezerRoots overrides the cgroup v1 freezer roots
	// (default /dev/freezer, /sys/fs/cgroup/freezer).
	FreezerRoots []string
	// PID overrides the pid written to cgroup.procs (default os.Getpid()).
	// It only changes the value written, never which process is inspected.
	PID int
	// ReadFile defaults to os.ReadFile.
	ReadFile func(name string) ([]byte, error)
	// WriteFile defaults to writeExisting, which refuses to create files.
	WriteFile func(name string, data []byte) error
	// Stat defaults to os.Stat.
	Stat func(name string) (os.FileInfo, error)
}

// Prepare moves the calling process out of the Android app freezer subtree.
//
// It is a no-op when the process is already safe: cgroup v2 root, a non-Android
// hierarchy (systemd slices, container root), or a kernel without a freezer
// controller. When the process sits in an app subtree it writes its own pid to
// the real root cgroup.procs of each freezing hierarchy and verifies the move
// by reading /proc/self/cgroup back. A read failure, a missing writable root or
// a process that is still inside an app subtree afterwards is returned as an
// error so the daemon can refuse to start instead of freezing minutes later.
//
// Call it once, at the very top of the daemon entry and before spawning the
// core, so the child inherits the escaped cgroup.
func Prepare() error { return PrepareWith(Options{}) }

// PrepareWith is Prepare with an injected environment; see Options.
func PrepareWith(o Options) error {
	e := newEnv(o)

	current, err := e.membership()
	if err != nil {
		return err
	}
	trapped := current.frozen()
	if len(trapped) == 0 {
		return nil
	}

	// Only ever the calling process, only ever its own pid.
	payload := []byte(strconv.Itoa(e.pid) + "\n")

	var notes []string
	for _, pl := range trapped {
		files := e.candidates(pl.kind, pl.path)
		if len(files) == 0 {
			notes = append(notes, fmt.Sprintf("%s %s 下没有可写的 %s", pl.kind, maskPath(pl.path), cgroupProcs))
			continue
		}
		for _, file := range files {
			if werr := e.writeFn(file, payload); werr != nil {
				notes = append(notes, fmt.Sprintf("写入 %s 失败: %v", file, short(werr.Error())))
				continue
			}
			after, aerr := e.membership()
			if aerr != nil {
				return fmt.Errorf("写入 %s 后核验失败: %w", file, aerr)
			}
			left := after.frozenOf(pl.kind)
			if len(left) == 0 {
				// This hierarchy no longer holds the process in an app subtree.
				break
			}
			notes = append(notes, fmt.Sprintf("写入 %s 后仍处于 %s %s", file, pl.kind, maskList(left)))
		}
	}

	// Final read-back decides: the process must be out of every app subtree.
	final, err := e.membership()
	if err != nil {
		return fmt.Errorf("最终核验失败: %w", err)
	}
	if left := final.frozen(); len(left) > 0 {
		if len(notes) == 0 {
			notes = append(notes, "写入未生效")
		}
		return fmt.Errorf("仍处于应用冻结子树（%s），无法脱离: %s", final.describeFrozen(), strings.Join(notes, "；"))
	}
	return nil
}

// Inspect reports, without writing anything, whether the process behind pid is
// safe from the Android cached-app freezer.
//
// procRoot is the procfs mount to read (/proc in production, an isolated fake
// directory in tests); an empty procRoot means DefaultProcRoot. pid <= 0
// inspects the calling process (/proc/self/cgroup). The detail is a short
// Chinese sentence with the numeric uid/pid masked; safe is false whenever the
// process sits in an app subtree, or when the membership cannot be read or
// parsed — an unreadable cgroup is never reported as safe.
func Inspect(procRoot string, pid int) (safe bool, detail string) {
	if procRoot == "" {
		procRoot = DefaultProcRoot
	}
	name := "self"
	if pid > 0 {
		name = strconv.Itoa(pid)
	}
	file := filepath.Join(procRoot, name, "cgroup")

	data, err := os.ReadFile(file)
	if err != nil {
		return false, fmt.Sprintf("无法读取 %s，不能确认已脱离应用冻结组（%s）", file, clipErr(err))
	}
	p, perr := parseCgroup(data)
	if perr != nil {
		return false, fmt.Sprintf("无法解析 %s（%s），不能确认已脱离应用冻结组", file, perr.Error())
	}
	if frozen := p.frozen(); len(frozen) > 0 {
		return false, fmt.Sprintf("仍在应用冻结子树（%s），切出应用后有冻结风险", p.describeFrozen())
	}
	return true, p.describeSafe()
}

// env is the resolved view of Options: defaults applied, paths joined.
type env struct {
	procRoot     string
	cgroupRoot   string
	freezerRoots []string
	pid          int
	readFn       func(string) ([]byte, error)
	writeFn      func(string, []byte) error
	statFn       func(string) (os.FileInfo, error)
	selfCgroup   string
	mountInfo    string
}

func newEnv(o Options) *env {
	e := &env{
		procRoot:     o.ProcRoot,
		cgroupRoot:   o.CgroupRoot,
		freezerRoots: o.FreezerRoots,
		pid:          o.PID,
		readFn:       o.ReadFile,
		writeFn:      o.WriteFile,
		statFn:       o.Stat,
	}
	if e.procRoot == "" {
		e.procRoot = DefaultProcRoot
	}
	if e.pid <= 0 {
		e.pid = os.Getpid()
	}
	if e.readFn == nil {
		e.readFn = os.ReadFile
	}
	if e.writeFn == nil {
		e.writeFn = writeExisting
	}
	if e.statFn == nil {
		e.statFn = os.Stat
	}
	// Membership and mounts are both read from the procfs root, never from a
	// path the caller cannot inject.
	e.selfCgroup = filepath.Join(e.procRoot, "self", "cgroup")
	e.mountInfo = filepath.Join(e.procRoot, "self", "mountinfo")
	return e
}

// membership reads and parses the calling process's cgroup membership.
func (e *env) membership() (placements, error) {
	data, err := e.readFn(e.selfCgroup)
	if err != nil {
		return placements{}, fmt.Errorf("读取 %s 失败，无法判定冻结组: %w", e.selfCgroup, err)
	}
	p, perr := parseCgroup(data)
	if perr != nil {
		return placements{}, fmt.Errorf("解析 %s 失败: %w", e.selfCgroup, perr)
	}
	return p, nil
}

// candidates lists the root cgroup.procs files that could move the process out
// of the hierarchy that currently holds it at path, best match first.
//
// Only the root cgroup.procs of a freezer hierarchy is ever a candidate: it
// belongs to the freezer (or unified) hierarchy itself, so writing it can never
// touch cpu, blkio or cpuset hierarchies. A candidate must already exist as a
// regular file — a missing file is skipped instead of being created.
func (e *env) candidates(kind, path string) []string {
	roots := make([]string, 0, 4)
	for _, m := range e.mounts() {
		switch {
		case kind == kindUnified && m.fstype == "cgroup2":
			roots = append(roots, m.point)
		case kind == kindFreezerV1 && m.fstype == "cgroup" && hasController(m.super, "freezer"):
			roots = append(roots, m.point)
		}
	}
	switch {
	case kind == kindUnified && e.cgroupRoot != "":
		roots = append(roots, e.cgroupRoot)
	case kind == kindUnified:
		roots = append(roots, DefaultCgroupRoot)
	case kind == kindFreezerV1 && len(e.freezerRoots) > 0:
		roots = append(roots, e.freezerRoots...)
	case kind == kindFreezerV1:
		roots = append(roots, defaultFreezerRoots...)
	}

	// Rank: 0 = the reported subtree exists under the root, so the root really
	// backs this hierarchy; 1 = the root cannot be inspected; 2 = the root is
	// readable but does not contain the subtree (still tried last, because the
	// read-back after the write is what actually proves the move).
	buckets := make([][]string, 3)
	seen := make(map[string]bool, len(roots))
	for _, root := range roots {
		if root == "" {
			continue
		}
		file := filepath.Join(root, cgroupProcs)
		if seen[file] {
			continue
		}
		seen[file] = true
		if !existingFile(e.statFn(file)) {
			continue
		}
		rank := e.rootRank(root, path)
		buckets[rank] = append(buckets[rank], file)
	}
	out := make([]string, 0, len(seen))
	for _, bucket := range buckets {
		out = append(out, bucket...)
	}
	return out
}

// rootRank scores how likely root is the mount that backs the membership path.
func (e *env) rootRank(root, path string) int {
	if path == "" || path == "/" {
		return 0
	}
	st, err := e.statFn(filepath.Join(root, strings.TrimPrefix(path, "/")))
	switch {
	case err == nil && st.IsDir():
		return 0
	case err == nil:
		return 2
	case errors.Is(err, os.ErrNotExist):
		return 2
	default:
		// Permission or I/O error: the subtree may exist yet be unreadable.
		return 1
	}
}

// mount is one mountinfo entry, reduced to the fields this package needs.
type mount struct {
	point  string
	fstype string
	super  string
}

// mounts parses /proc/self/mountinfo through the injected reader. A missing or
// unreadable mountinfo is not an error: the override and built-in roots still
// apply, and the read-back after the write decides whether the move worked.
func (e *env) mounts() []mount {
	data, err := e.readFn(e.mountInfo)
	if err != nil {
		return nil
	}
	return parseMountInfo(data)
}

// writeExisting writes data to a cgroup file that already exists. O_CREATE is
// deliberately absent: a misplaced root must fail loudly instead of
// fabricating a hierarchy. No fsync is issued — cgroup files have no backing
// store and the kernel applies the pid move before the write returns.
func writeExisting(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}
