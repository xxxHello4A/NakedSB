package freezer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// The tests stay strictly inside t.TempDir(): a fake procfs holds the cgroup
// and mountinfo files, fake cgroup roots hold cgroup.procs. Every read, write
// and stat goes through Options, so nothing can reach /sys, /dev or a real
// Android cgroup. The real root paths never appear in any test case.

const testPID = 4321

// v1Lines are the cgroup v1 hierarchies reported on an Android GKI 5.15 device
// (see the v0.2.3 field report); none of them is a freezer hierarchy.
const v1Lines = "4:memory:/\n3:cpuset:/top-app/other\n2:cpu:/background\n1:blkio:/background\n"

// writeRec is one recorded call to the injected writer.
type writeRec struct {
	path string
	data string
}

// fixture is an isolated procfs plus fake cgroup mounts.
type fixture struct {
	t           *testing.T
	procRoot    string
	cgroupRoot  string
	freezerRoot string
	writes      []writeRec
	// onWrite simulates the kernel effect of an accepted cgroup.procs write.
	onWrite func(rec writeRec)
	// writeErrs makes the writer fail for specific paths.
	writeErrs map[string]error
	// failRead makes the reader fail for specific paths.
	failRead map[string]error
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	base := t.TempDir()
	f := &fixture{
		t:           t,
		procRoot:    filepath.Join(base, "proc"),
		cgroupRoot:  filepath.Join(base, "sys-fs-cgroup"),
		freezerRoot: filepath.Join(base, "dev-freezer"),
		writeErrs:   map[string]error{},
		failRead:    map[string]error{},
	}
	for _, dir := range []string{f.procRoot, filepath.Join(f.procRoot, "self"), f.cgroupRoot, f.freezerRoot} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	return f
}

func (f *fixture) cgroupPath() string { return filepath.Join(f.procRoot, "self", "cgroup") }

func (f *fixture) mountInfoPath() string { return filepath.Join(f.procRoot, "self", "mountinfo") }

func (f *fixture) setFile(path, content string) {
	f.t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		f.t.Fatalf("write %s: %v", path, err)
	}
}

func (f *fixture) setCgroup(content string) { f.setFile(f.cgroupPath(), content) }

func (f *fixture) cgroup() string {
	f.t.Helper()
	data, err := os.ReadFile(f.cgroupPath())
	if err != nil {
		f.t.Fatalf("read cgroup: %v", err)
	}
	return string(data)
}

// addRoot creates a fake cgroup mount root and, when subtree is not empty, the
// subtree directory the kernel would have created for an app process. Both the
// subtree directory and cgroup.procs are real files inside the temp dir.
func (f *fixture) addRoot(root, subtree string) {
	f.t.Helper()
	if subtree != "" {
		if err := os.MkdirAll(filepath.Join(root, strings.TrimPrefix(subtree, "/")), 0o755); err != nil {
			f.t.Fatalf("mkdir subtree: %v", err)
		}
	}
	f.setFile(filepath.Join(root, cgroupProcs), "1\n2\n")
}

// options is the injected environment: everything points inside the fixture.
func (f *fixture) options() Options {
	return Options{
		ProcRoot:     f.procRoot,
		CgroupRoot:   f.cgroupRoot,
		FreezerRoots: []string{f.freezerRoot},
		PID:          testPID,
		WriteFile:    f.write,
	}
}

// write records the attempt, writes the real (existing) fake file and then
// applies the simulated kernel effect.
func (f *fixture) write(path string, data []byte) error {
	f.writes = append(f.writes, writeRec{path: path, data: string(data)})
	if err := f.writeErrs[path]; err != nil {
		return err
	}
	if err := writeExisting(path, data); err != nil {
		return err
	}
	if f.onWrite != nil {
		f.onWrite(writeRec{path: path, data: string(data)})
	}
	return nil
}

// effectUnified rewrites the unified line to "/" when the write lands on the
// fake cgroup v2 root, mimicking the kernel moving the process.
func (f *fixture) effectUnified(rec writeRec) {
	if rec.path != filepath.Join(f.cgroupRoot, cgroupProcs) {
		return
	}
	f.rewriteLines(func(line string) string {
		if strings.HasPrefix(line, "0::") {
			return "0::/"
		}
		return line
	})
}

// effectFreezerV1 rewrites the freezer hierarchy line to "/" when the write
// lands on the fake cgroup v1 freezer root.
func (f *fixture) effectFreezerV1(rec writeRec) {
	if rec.path != filepath.Join(f.freezerRoot, cgroupProcs) {
		return
	}
	f.rewriteLines(func(line string) string {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) == 3 && parts[0] != "0" && hasController(parts[1], "freezer") {
			return parts[0] + ":" + parts[1] + ":/"
		}
		return line
	})
}

func (f *fixture) rewriteLines(edit func(string) string) {
	f.t.Helper()
	var out []string
	for _, line := range strings.Split(strings.TrimRight(f.cgroup(), "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		out = append(out, edit(line))
	}
	f.setCgroup(strings.Join(out, "\n") + "\n")
}

// mountInfo writes a fake /proc/self/mountinfo from raw lines.
func (f *fixture) mountInfo(lines ...string) {
	f.t.Helper()
	f.setFile(f.mountInfoPath(), strings.Join(lines, "\n")+"\n")
}

// cgroup2Mount renders a cgroup2 mountinfo line, mirroring the field layout
// reported on the Android GKI 5.15 device.
func cgroup2Mount(point string) string {
	return fmt.Sprintf("24 8150 0:27 / %s rw,nosuid,nodev,noexec,relatime master:20 - cgroup2 none rw,memory_recursiveprot", point)
}

// cgroupV1Mount renders a cgroup v1 mountinfo line carrying controllers.
func cgroupV1Mount(point, controllers string) string {
	return fmt.Sprintf("5 8121 0:28 / %s rw,nosuid,nodev,noexec,relatime master:21 - cgroup none rw,%s", point, controllers)
}

func (f *fixture) onlyWrite() writeRec {
	f.t.Helper()
	if len(f.writes) != 1 {
		f.t.Fatalf("期望 1 次写入，实际 %d 次: %+v", len(f.writes), f.writes)
	}
	return f.writes[0]
}

func TestPrepareNoopAtCgroupRoot(t *testing.T) {
	// The documented escape target: once at "0::/" there is nothing to do.
	f := newFixture(t)
	f.setCgroup(v1Lines + "0::/\n")
	f.addRoot(f.cgroupRoot, "")
	f.mountInfo(cgroup2Mount(f.cgroupRoot))

	if err := PrepareWith(f.options()); err != nil {
		t.Fatalf("已在根组时不应报错: %v", err)
	}
	if len(f.writes) != 0 {
		t.Fatalf("已在根组时不应写入: %+v", f.writes)
	}
}

func TestPrepareNoopOnNonAndroidHierarchy(t *testing.T) {
	cases := map[string]string{
		"containerdocker":      "0::/\n",
		"systemdslice":         "1:name=systemd:/user.slice/user-1000.slice/session-1.scope\n0::/user.slice/user-1000.slice/session-1.scope\n",
		"androidSystemGroup":   "3:cpuset:/top-app/other\n2:cpu:/background\n1:blkio:/background\n0::/system\n",
		"v1FreezerAlreadySafe": "2:freezer:/\n2:cpu:/background\n0::/\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.setCgroup(content)
			f.addRoot(f.cgroupRoot, "")
			f.addRoot(f.freezerRoot, "")
			f.mountInfo(cgroup2Mount(f.cgroupRoot), cgroupV1Mount(f.freezerRoot, "freezer"))

			if err := PrepareWith(f.options()); err != nil {
				t.Fatalf("非应用子树不应报错: %v", err)
			}
			if len(f.writes) != 0 {
				t.Fatalf("非应用子树不应写入: %+v", f.writes)
			}
		})
	}
}

func TestPrepareEscapesUnifiedAppSubtree(t *testing.T) {
	// Field report: hybrid device, freezer on the unified v2 hierarchy.
	f := newFixture(t)
	f.setCgroup(v1Lines + "0::/apps/uid_10327/pid_20211\n")
	f.addRoot(f.cgroupRoot, "/apps/uid_10327/pid_20211")
	f.mountInfo(cgroup2Mount(f.cgroupRoot))
	f.onWrite = f.effectUnified

	if err := PrepareWith(f.options()); err != nil {
		t.Fatalf("脱离统一层级失败: %v", err)
	}
	rec := f.onlyWrite()
	if want := filepath.Join(f.cgroupRoot, cgroupProcs); rec.path != want {
		t.Errorf("写入目标 = %q，期望 %q", rec.path, want)
	}
	// Only our own pid, nothing else.
	if got, want := strings.TrimRight(rec.data, "\n"), strconv.Itoa(testPID); got != want {
		t.Errorf("写入内容 = %q，期望仅自身 PID %q", rec.data, want)
	}
	if strings.Contains(rec.data, "20211") || strings.Contains(rec.data, "\n2") {
		t.Errorf("写入内容包含其他 PID: %q", rec.data)
	}
	if got := f.cgroup(); !strings.HasSuffix(got, "0::/\n") {
		t.Errorf("假内核未切到根组，cgroup = %q", got)
	}
}

func TestPrepareEscapesV1FreezerOnly(t *testing.T) {
	f := newFixture(t)
	f.setCgroup("1:freezer:/apps/uid_10123/pid_999\n2:cpu:/background\n0::/\n")
	f.addRoot(f.cgroupRoot, "")
	f.addRoot(f.freezerRoot, "/apps/uid_10123/pid_999")
	f.mountInfo(cgroup2Mount(f.cgroupRoot), cgroupV1Mount(f.freezerRoot, "freezer"))
	f.onWrite = f.effectFreezerV1

	if err := PrepareWith(f.options()); err != nil {
		t.Fatalf("脱离 v1 freezer 失败: %v", err)
	}
	rec := f.onlyWrite()
	if want := filepath.Join(f.freezerRoot, cgroupProcs); rec.path != want {
		t.Errorf("写入目标 = %q，期望 %q", rec.path, want)
	}
	if strings.TrimSpace(rec.data) != strconv.Itoa(testPID) {
		t.Errorf("写入内容 = %q，期望自身 PID", rec.data)
	}
}

func TestPrepareEscapesBothHierarchies(t *testing.T) {
	f := newFixture(t)
	f.setCgroup("2:freezer:/apps/uid_10327/pid_20211\n0::/uid_10327/pid_20211\n")
	f.addRoot(f.cgroupRoot, "/uid_10327/pid_20211")
	f.addRoot(f.freezerRoot, "/apps/uid_10327/pid_20211")
	f.mountInfo(cgroup2Mount(f.cgroupRoot), cgroupV1Mount(f.freezerRoot, "freezer"))
	f.onWrite = func(rec writeRec) {
		f.effectUnified(rec)
		f.effectFreezerV1(rec)
	}

	if err := PrepareWith(f.options()); err != nil {
		t.Fatalf("两个层级都应脱离: %v", err)
	}
	if len(f.writes) != 2 {
		t.Fatalf("期望 2 次写入，实际 %+v", f.writes)
	}
	got := map[string]bool{}
	for _, rec := range f.writes {
		got[rec.path] = true
		if strings.TrimSpace(rec.data) != strconv.Itoa(testPID) {
			t.Errorf("写入内容 = %q，期望仅自身 PID", rec.data)
		}
	}
	for _, want := range []string{filepath.Join(f.cgroupRoot, cgroupProcs), filepath.Join(f.freezerRoot, cgroupProcs)} {
		if !got[want] {
			t.Errorf("缺少对 %s 的写入，实际 %+v", want, f.writes)
		}
	}
}

func TestPrepareNeverWritesOtherControllers(t *testing.T) {
	// cpu/blkio/cpuset/background lines must be ignored: only the freezer
	// hierarchy root is ever written.
	f := newFixture(t)
	f.setCgroup(v1Lines + "0::/apps/uid_10327/pid_20211\n")
	f.addRoot(f.cgroupRoot, "/apps/uid_10327/pid_20211")
	f.addRoot(f.freezerRoot, "")
	f.mountInfo(cgroup2Mount(f.cgroupRoot), cgroupV1Mount(f.freezerRoot, "freezer"))
	f.onWrite = f.effectUnified

	if err := PrepareWith(f.options()); err != nil {
		t.Fatalf("脱离失败: %v", err)
	}
	rec := f.onlyWrite()
	if rec.path != filepath.Join(f.cgroupRoot, cgroupProcs) {
		t.Errorf("只应写 freezer 相关根 cgroup.procs，实际 %q", rec.path)
	}
	for _, forbidden := range []string{"cpuctl", "blkio", "cpuset", "cgroup.freeze", "freezer.state", "cpu/", "memory/"} {
		if strings.Contains(rec.path, forbidden) {
			t.Errorf("写入了非 freezer 目标 %q (命中 %q)", rec.path, forbidden)
		}
	}
}

func TestPrepareUsesMountInfoRootBeforeOverride(t *testing.T) {
	// The real cgroup2 mount is named by mountinfo; the override loses.
	f := newFixture(t)
	real := filepath.Join(t.TempDir(), "real-cgroup2")
	if err := os.MkdirAll(filepath.Join(real, "apps", "uid_10327", "pid_20211"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	f.setFile(filepath.Join(real, cgroupProcs), "")
	f.setCgroup("0::/apps/uid_10327/pid_20211\n")
	f.addRoot(f.cgroupRoot, "/apps/uid_10327/pid_20211")
	f.mountInfo(cgroup2Mount(real))
	f.onWrite = func(rec writeRec) {
		if rec.path == filepath.Join(real, cgroupProcs) {
			f.setCgroup("0::/\n")
		}
	}

	if err := PrepareWith(f.options()); err != nil {
		t.Fatalf("脱离失败: %v", err)
	}
	if rec := f.onlyWrite(); rec.path != filepath.Join(real, cgroupProcs) {
		t.Errorf("应优先写 mountinfo 中的 cgroup2 挂载，实际 %q", rec.path)
	}
}

func TestPreparePrefersRootBackingTheSubtree(t *testing.T) {
	// Two cgroup2 mounts are listed; only one of them actually contains the
	// reported subtree, so it must be tried first.
	f := newFixture(t)
	stale := filepath.Join(t.TempDir(), "stale-cgroup2")
	if err := os.MkdirAll(stale, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	f.setFile(filepath.Join(stale, cgroupProcs), "")
	f.setCgroup("0::/apps/uid_10327/pid_20211\n")
	f.addRoot(f.cgroupRoot, "/apps/uid_10327/pid_20211")
	f.mountInfo(cgroup2Mount(stale), cgroup2Mount(f.cgroupRoot))
	f.onWrite = f.effectUnified

	if err := PrepareWith(f.options()); err != nil {
		t.Fatalf("脱离失败: %v", err)
	}
	if rec := f.onlyWrite(); rec.path != filepath.Join(f.cgroupRoot, cgroupProcs) {
		t.Errorf("应优先写入包含子树的根，实际 %q", rec.path)
	}
}

func TestPrepareSkipsUnwritableRootAndVerifies(t *testing.T) {
	// The first candidate rejects the write (EACCES); the next one is written
	// and verified by the read-back.
	f := newFixture(t)
	bad := filepath.Join(t.TempDir(), "readonly-cgroup2")
	alt := filepath.Join(t.TempDir(), "alt-cgroup2")
	for _, root := range []string{bad, alt} {
		if err := os.MkdirAll(filepath.Join(root, "apps", "uid_10327", "pid_20211"), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		f.setFile(filepath.Join(root, cgroupProcs), "")
	}
	f.setCgroup("0::/apps/uid_10327/pid_20211\n")
	f.mountInfo(cgroup2Mount(bad), cgroup2Mount(alt))
	f.writeErrs[filepath.Join(bad, cgroupProcs)] = errors.New("permission denied")
	f.onWrite = func(rec writeRec) {
		if rec.path == filepath.Join(alt, cgroupProcs) {
			f.setCgroup("0::/\n")
		}
	}

	if err := PrepareWith(f.options()); err != nil {
		t.Fatalf("第二个候选可写时不应报错: %v", err)
	}
	if len(f.writes) != 2 {
		t.Fatalf("应先试只读根再试可写根，实际 %+v", f.writes)
	}
	if f.writes[0].path != filepath.Join(bad, cgroupProcs) || f.writes[1].path != filepath.Join(alt, cgroupProcs) {
		t.Errorf("候选顺序不符: %+v", f.writes)
	}
}

func TestPrepareReportsEveryCandidateFailure(t *testing.T) {
	f := newFixture(t)
	f.setCgroup("0::/apps/uid_10327/pid_20211\n")
	f.addRoot(f.cgroupRoot, "/apps/uid_10327/pid_20211")
	f.mountInfo(cgroup2Mount(f.cgroupRoot))
	f.writeErrs[filepath.Join(f.cgroupRoot, cgroupProcs)] = errors.New("read-only file system")

	err := PrepareWith(f.options())
	if err == nil {
		t.Fatal("写入失败应报错")
	}
	msg := err.Error()
	for _, want := range []string{"仍处于应用冻结子树", "read-only file system", "写入"} {
		if !strings.Contains(msg, want) {
			t.Errorf("错误缺少 %q: %v", want, msg)
		}
	}
	for _, leak := range []string{"10327", "20211"} {
		if strings.Contains(msg, leak) {
			t.Errorf("错误信息未脱敏: %v", msg)
		}
	}
}

func TestPrepareReportsWriteFailure(t *testing.T) {
	f := newFixture(t)
	f.setCgroup("0::/apps/uid_10327/pid_20211\n")
	f.addRoot(f.cgroupRoot, "/apps/uid_10327/pid_20211")
	f.mountInfo(cgroup2Mount(f.cgroupRoot))
	f.writeErrs[filepath.Join(f.cgroupRoot, cgroupProcs)] = errors.New("permission denied")

	err := PrepareWith(f.options())
	if err == nil {
		t.Fatal("写入失败应报错")
	}
	if !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("错误应包含底层原因: %v", err)
	}
	if !strings.Contains(err.Error(), filepath.Join(f.cgroupRoot, cgroupProcs)) {
		t.Errorf("错误应包含写入目标: %v", err)
	}
}

func TestPrepareErrorsWhenStillTrappedAfterWrite(t *testing.T) {
	// The write is accepted but the read-back still reports the app subtree
	// (wrong mount): the caller must be told so it can refuse to start.
	f := newFixture(t)
	f.setCgroup("0::/apps/uid_10327/pid_20211\n")
	f.addRoot(f.cgroupRoot, "/apps/uid_10327/pid_20211")
	f.mountInfo(cgroup2Mount(f.cgroupRoot))
	// no onWrite effect: the simulated kernel ignores the write

	err := PrepareWith(f.options())
	if err == nil {
		t.Fatal("写后仍在应用子树应报错")
	}
	msg := err.Error()
	for _, want := range []string{"仍处于应用冻结子树", "cgroup v2 /apps/uid_***/pid_***", "写入"} {
		if !strings.Contains(msg, want) {
			t.Errorf("错误缺少 %q: %v", want, msg)
		}
	}
	for _, leak := range []string{"10327", "20211", strconv.Itoa(testPID)} {
		if strings.Contains(msg, leak) {
			t.Errorf("错误信息泄露了 %s: %v", leak, msg)
		}
	}
}

func TestPrepareFailsWhenCgroupUnreadable(t *testing.T) {
	f := newFixture(t)
	// No self/cgroup file at all.
	f.addRoot(f.cgroupRoot, "")
	err := PrepareWith(f.options())
	if err == nil {
		t.Fatal("无法读取归属时必须报错")
	}
	if !strings.Contains(err.Error(), "读取") || !strings.Contains(err.Error(), f.cgroupPath()) {
		t.Errorf("错误应说明读取失败与路径: %v", err)
	}
	if len(f.writes) != 0 {
		t.Errorf("读取失败时不应写入: %+v", f.writes)
	}
}

func TestPrepareFailsWhenCgroupMalformed(t *testing.T) {
	f := newFixture(t)
	f.setCgroup("no-colons-here\n")
	err := PrepareWith(f.options())
	if err == nil {
		t.Fatal("无法解析归属时必须报错")
	}
	if !strings.Contains(err.Error(), "解析") {
		t.Errorf("错误应说明解析失败: %v", err)
	}
	if len(f.writes) != 0 {
		t.Errorf("解析失败时不应写入: %+v", f.writes)
	}
}

func TestPrepareFailsWhenReadBackFails(t *testing.T) {
	f := newFixture(t)
	f.setCgroup("0::/apps/uid_10327/pid_20211\n")
	f.addRoot(f.cgroupRoot, "/apps/uid_10327/pid_20211")
	f.mountInfo(cgroup2Mount(f.cgroupRoot))
	reads := 0
	opts := f.options()
	opts.ReadFile = func(name string) ([]byte, error) {
		reads++
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		if reads > 1 && name == f.cgroupPath() {
			return nil, errors.New("procfs gone")
		}
		return data, nil
	}

	err := PrepareWith(opts)
	if err == nil {
		t.Fatal("核验读取失败必须报错")
	}
	if !strings.Contains(err.Error(), "核验失败") {
		t.Errorf("错误应说明核验失败: %v", err)
	}
}

func TestPrepareFailsWhenNoRootExists(t *testing.T) {
	// App subtree reported, but no hierarchy root has a cgroup.procs file.
	f := newFixture(t)
	f.setCgroup("0::/apps/uid_10327/pid_20211\n")
	f.mountInfo() // no mounts
	opts := f.options()
	opts.CgroupRoot = filepath.Join(t.TempDir(), "empty-cgroup-root")
	opts.FreezerRoots = []string{filepath.Join(t.TempDir(), "empty-freezer-root")}

	err := PrepareWith(opts)
	if err == nil {
		t.Fatal("找不到可写根时必须报错")
	}
	if !strings.Contains(err.Error(), "没有可写的 cgroup.procs") {
		t.Errorf("错误应说明缺少可写根: %v", err)
	}
	if len(f.writes) != 0 {
		t.Errorf("无可写根时不应写入: %+v", f.writes)
	}
}

func TestPrepareDoesNotCreateFiles(t *testing.T) {
	// The subtree exists but cgroup.procs does not: Prepare must fail instead
	// of creating a file, with the real writer as well.
	f := newFixture(t)
	f.setCgroup("0::/apps/uid_10327/pid_20211\n")
	if err := os.MkdirAll(filepath.Join(f.cgroupRoot, "apps", "uid_10327", "pid_20211"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	f.mountInfo(cgroup2Mount(f.cgroupRoot))
	opts := Options{
		ProcRoot:     f.procRoot,
		CgroupRoot:   f.cgroupRoot,
		FreezerRoots: []string{f.freezerRoot},
		PID:          testPID,
	}

	if err := PrepareWith(opts); err == nil {
		t.Fatal("缺少 cgroup.procs 时应报错")
	}
	if _, err := os.Stat(filepath.Join(f.cgroupRoot, cgroupProcs)); !os.IsNotExist(err) {
		t.Fatalf("不得创建 cgroup.procs，err=%v", err)
	}
}

func TestPrepareEscapesWhenStatIsDenied(t *testing.T) {
	// SELinux can deny stat on /sys/fs/cgroup while a privileged daemon may
	// still write the file: a denied stat must not drop the candidate.
	f := newFixture(t)
	f.setCgroup("0::/apps/uid_10327/pid_20211\n")
	f.addRoot(f.cgroupRoot, "/apps/uid_10327/pid_20211")
	f.mountInfo(cgroup2Mount(f.cgroupRoot))
	f.onWrite = f.effectUnified
	opts := f.options()
	opts.Stat = func(name string) (os.FileInfo, error) {
		return nil, &os.PathError{Op: "stat", Path: name, Err: os.ErrPermission}
	}

	if err := PrepareWith(opts); err != nil {
		t.Fatalf("stat 被拒但写入成功时应完成脱离: %v", err)
	}
	if rec := f.onlyWrite(); rec.path != filepath.Join(f.cgroupRoot, cgroupProcs) {
		t.Errorf("写入目标 = %q", rec.path)
	}
}

func TestExistingFile(t *testing.T) {
	dirInfo, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	file := filepath.Join(t.TempDir(), "cgroup.procs")
	if err := os.WriteFile(file, []byte("1\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	fileInfo, err := os.Stat(file)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	cases := []struct {
		name string
		st   os.FileInfo
		err  error
		want bool
	}{
		{"regularFile", fileInfo, nil, true},
		{"directory", dirInfo, nil, false},
		{"missing", nil, os.ErrNotExist, false},
		{"notADirectory", nil, syscall.ENOTDIR, false},
		{"permissionDenied", nil, os.ErrPermission, true},
		{"ioError", nil, errors.New("input/output error"), true},
	}
	for _, tc := range cases {
		if got := existingFile(tc.st, tc.err); got != tc.want {
			t.Errorf("%s: existingFile = %v，期望 %v", tc.name, got, tc.want)
		}
	}
}

func TestWriteExistingRefusesToCreate(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "cgroup.procs")
	if err := writeExisting(missing, []byte("4321\n")); err == nil {
		t.Fatal("writeExisting 不应创建文件")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("文件不应存在，err=%v", err)
	}
}

func TestPrepareToleratesMissingMountInfo(t *testing.T) {
	// No mountinfo (old kernels): the configured root is used and verified.
	f := newFixture(t)
	f.setCgroup(v1Lines + "0::/apps/uid_10327/pid_20211\n")
	f.addRoot(f.cgroupRoot, "/apps/uid_10327/pid_20211")
	f.onWrite = f.effectUnified

	if err := PrepareWith(f.options()); err != nil {
		t.Fatalf("缺少 mountinfo 时仍应能脱离: %v", err)
	}
	if rec := f.onlyWrite(); rec.path != filepath.Join(f.cgroupRoot, cgroupProcs) {
		t.Errorf("写入目标 = %q", rec.path)
	}
}

func TestPrepareIsIdempotent(t *testing.T) {
	f := newFixture(t)
	f.setCgroup("0::/apps/uid_10327/pid_20211\n")
	f.addRoot(f.cgroupRoot, "/apps/uid_10327/pid_20211")
	f.mountInfo(cgroup2Mount(f.cgroupRoot))
	f.onWrite = f.effectUnified

	if err := PrepareWith(f.options()); err != nil {
		t.Fatalf("首次脱离失败: %v", err)
	}
	first := len(f.writes)
	if first != 1 {
		t.Fatalf("首次应写 1 次，实际 %d", first)
	}
	if err := PrepareWith(f.options()); err != nil {
		t.Fatalf("第二次调用应 no-op: %v", err)
	}
	if len(f.writes) != first {
		t.Errorf("第二次调用不应再写: %+v", f.writes)
	}
}

func TestPrepareDefaultEnvTargetsRealPaths(t *testing.T) {
	// The zero value must describe the real system: /proc and /sys/fs/cgroup.
	e := newEnv(Options{})
	if e.procRoot != DefaultProcRoot {
		t.Errorf("默认 ProcRoot = %q", e.procRoot)
	}
	if e.selfCgroup != filepath.Join(DefaultProcRoot, "self", "cgroup") {
		t.Errorf("默认归属文件 = %q", e.selfCgroup)
	}
	if e.mountInfo != filepath.Join(DefaultProcRoot, "self", "mountinfo") {
		t.Errorf("默认挂载表 = %q", e.mountInfo)
	}
	if e.pid != os.Getpid() {
		t.Errorf("默认 PID = %d，期望自身 %d", e.pid, os.Getpid())
	}

	// Candidates are computed from an injected snapshot of the real roots by
	// pointing stat at a fake root: the default fallback must be
	// /sys/fs/cgroup/cgroup.procs and never a cpu/blkio/cpuset file.
	f := newFixture(t)
	f.addRoot(f.cgroupRoot, "")
	opts := Options{
		ProcRoot:   f.procRoot,
		CgroupRoot: "",
		Stat: func(name string) (os.FileInfo, error) {
			if name == filepath.Join(DefaultCgroupRoot, cgroupProcs) {
				return os.Stat(filepath.Join(f.cgroupRoot, cgroupProcs))
			}
			return nil, os.ErrNotExist
		},
		ReadFile: func(name string) ([]byte, error) {
			if name == filepath.Join(f.procRoot, "self", "mountinfo") {
				return nil, os.ErrNotExist
			}
			return nil, os.ErrNotExist
		},
	}
	e2 := newEnv(opts)
	got := e2.candidates(kindUnified, "/apps/uid_1/pid_2")
	want := []string{filepath.Join(DefaultCgroupRoot, cgroupProcs)}
	if len(got) != 1 || got[0] != want[0] {
		t.Errorf("默认 v2 候选 = %v，期望 %v", got, want)
	}
	// The v1 freezer fallback list is the Android/mainline pair.
	if len(defaultFreezerRoots) == 0 || defaultFreezerRoots[0] != "/dev/freezer" {
		t.Errorf("默认 v1 freezer 根 = %v", defaultFreezerRoots)
	}
}
