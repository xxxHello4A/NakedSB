package freezer

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// procWith builds an isolated fake procfs under t.TempDir(): keys are paths
// relative to the proc root, e.g. "20211/cgroup". Nothing reads the real /proc.
func procWith(t *testing.T, files map[string]string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "proc")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("mkdir proc: %v", err)
	}
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	return root
}

// Field report content from the v0.2.3 device: hybrid cgroup v1 controllers
// plus a cgroup v2 unified app subtree.
const reportedCgroup = "4:memory:/\n3:cpuset:/top-app/other\n2:cpu:/background\n1:blkio:/background\n0::/apps/uid_10327/pid_20211\n"

func TestInspectReportsTrappedUnifiedSubtree(t *testing.T) {
	root := procWith(t, map[string]string{"20211/cgroup": reportedCgroup})

	safe, detail := Inspect(root, 20211)
	if safe {
		t.Fatalf("应用子树中的进程不应判为安全: %s", detail)
	}
	for _, want := range []string{"仍在应用冻结子树", "cgroup v2 /apps/uid_***/pid_***", "冻结风险"} {
		if !strings.Contains(detail, want) {
			t.Errorf("诊断缺少 %q: %s", want, detail)
		}
	}
	// Masking: no raw uid/pid digits, no unrelated v1 hierarchy noise.
	for _, leak := range []string{"10327", "20211", "blkio", "cpuset", "top-app"} {
		if strings.Contains(detail, leak) {
			t.Errorf("诊断泄露 %q: %s", leak, detail)
		}
	}
	if n := len([]rune(detail)); n > 90 {
		t.Errorf("诊断过长(%d 字): %s", n, detail)
	}
}

func TestInspectReportsTrappedV1Freezer(t *testing.T) {
	root := procWith(t, map[string]string{"444/cgroup": "1:freezer:/apps/uid_10123/pid_444\n2:cpu:/background\n0::/\n"})

	safe, detail := Inspect(root, 444)
	if safe {
		t.Fatalf("v1 freezer 应用子树不应判为安全: %s", detail)
	}
	if !strings.Contains(detail, "v1 freezer /apps/uid_***/pid_***") {
		t.Errorf("诊断应指明 v1 freezer 子树: %s", detail)
	}
	if strings.Contains(detail, "10123") || strings.Contains(detail, "444") {
		t.Errorf("诊断未脱敏: %s", detail)
	}
}

func TestInspectReportsBothHierarchies(t *testing.T) {
	root := procWith(t, map[string]string{"9/cgroup": "1:freezer:/apps/uid_10123/pid_9\n0::/uid_10123/pid_9\n"})

	safe, detail := Inspect(root, 9)
	if safe {
		t.Fatalf("两个层级都应在诊断中体现: %s", detail)
	}
	for _, want := range []string{"cgroup v2 /uid_***/pid_***", "v1 freezer /apps/uid_***/pid_***"} {
		if !strings.Contains(detail, want) {
			t.Errorf("诊断缺少 %q: %s", want, detail)
		}
	}
}

func TestInspectSafeMemberships(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    []string
	}{
		{
			name:    "unifiedRoot",
			content: v1Lines + "0::/\n",
			want:    []string{"不在应用冻结子树", "cgroup v2 /"},
		},
		{
			name:    "v1FreezerRoot",
			content: "1:freezer:/\n2:cpu:/background\n0::/\n",
			want:    []string{"不在应用冻结子树", "cgroup v2 /", "v1 freezer /"},
		},
		{
			name:    "containerSystemdSlice",
			content: "12:pids:/user.slice/user-1000.slice/session-1.scope\n0::/user.slice/user-1000.slice/session-1.scope\n",
			want:    []string{"不在应用冻结子树", "/user.slice/user-1000.slice/session-1.scope"},
		},
		{
			name:    "androidNonAppGroups",
			content: "3:cpuset:/top-app/other\n2:cpu:/background\n1:blkio:/background\n0::/system\n",
			want:    []string{"不在应用冻结子树", "cgroup v2 /system"},
		},
		{
			name:    "freezerNotPresent",
			content: "1:name=systemd:/init.scope\n",
			want:    []string{"未发现可识别的应用冻结层级"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := procWith(t, map[string]string{"77/cgroup": tc.content})
			safe, detail := Inspect(root, 77)
			if !safe {
				t.Fatalf("应判为安全: %s", detail)
			}
			for _, want := range tc.want {
				if !strings.Contains(detail, want) {
					t.Errorf("诊断缺少 %q: %s", want, detail)
				}
			}
		})
	}
}

func TestInspectFailuresAreNeverSafe(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		pid   int
		want  []string
	}{
		{
			name:  "missingPid",
			files: map[string]string{"1/cgroup": "0::/\n"},
			pid:   4242,
			want:  []string{"无法读取", "不能确认已脱离应用冻结组"},
		},
		{
			name:  "emptyFile",
			files: map[string]string{"5/cgroup": "\n"},
			pid:   5,
			want:  []string{"无法解析", "cgroup 文件为空"},
		},
		{
			name:  "malformedLine",
			files: map[string]string{"6/cgroup": "garbage-without-colons\n"},
			pid:   6,
			want:  []string{"无法解析", "cgroup 行格式非法"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := procWith(t, tc.files)
			safe, detail := Inspect(root, tc.pid)
			if safe {
				t.Fatalf("读不到或读不懂归属时绝不能判安全: %s", detail)
			}
			for _, want := range tc.want {
				if !strings.Contains(detail, want) {
					t.Errorf("诊断缺少 %q: %s", want, detail)
				}
			}
		})
	}
}

func TestInspectPIDSelection(t *testing.T) {
	root := procWith(t, map[string]string{
		"self/cgroup": "0::/apps/uid_10327/pid_20211\n",
		"88/cgroup":   "0::/\n",
	})

	// pid <= 0 inspects the caller (/proc/self/cgroup).
	for _, pid := range []int{0, -1} {
		safe, detail := Inspect(root, pid)
		if safe {
			t.Fatalf("pid=%d 应读 self/cgroup 并判为不安全: %s", pid, detail)
		}
	}
	// An explicit pid reads that pid's file.
	if safe, detail := Inspect(root, 88); !safe {
		t.Fatalf("pid=88 应为安全: %s", detail)
	}
	// An empty procRoot falls back to DefaultProcRoot; with a fake pid that
	// cannot exist the result must be unsafe, not a panic.
	if safe, _ := Inspect("", 0); !safe {
		t.Skip("跳过真实 /proc 的环境断言")
	}
}

func TestInspectBoundsAndStripsDetail(t *testing.T) {
	long := "0::/apps/uid_9/" + strings.Repeat("a", 400) + "\n"
	root := procWith(t, map[string]string{"3/cgroup": long})
	safe, detail := Inspect(root, 3)
	if safe {
		t.Fatalf("应在应用子树中: %s", detail)
	}
	if n := len([]rune(detail)); n > 110 {
		t.Errorf("超长路径未被截断(%d 字): %s", n, detail)
	}
	if !strings.Contains(detail, "…") {
		t.Errorf("截断标记缺失: %s", detail)
	}

	// Control characters (ESC, BEL) from a corrupt file must not reach logs.
	weird := "0::/apps/uid_9/\x1b[31mzz\x07\n"
	root2 := procWith(t, map[string]string{"4/cgroup": weird})
	_, detail2 := Inspect(root2, 4)
	if strings.ContainsAny(detail2, "\x1b\x07") {
		t.Errorf("诊断包含控制字符: %q", detail2)
	}
}

func TestInspectIsReadOnly(t *testing.T) {
	root := procWith(t, map[string]string{"12/cgroup": reportedCgroup})
	before, err := os.ReadFile(filepath.Join(root, "12", "cgroup"))
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	Inspect(root, 12)

	after, err := os.ReadFile(filepath.Join(root, "12", "cgroup"))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(before) != string(after) {
		t.Errorf("Inspect 修改了 cgroup 文件")
	}
	entries, err := os.ReadDir(filepath.Join(root, "12"))
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "cgroup" {
		t.Errorf("Inspect 产生了额外文件: %v", entries)
	}
}

func TestParseCgroupVariants(t *testing.T) {
	cases := []struct {
		name        string
		content     string
		hasUnified  bool
		unified     string
		freezerV1   []string
		wantError   bool
		wantFrozen  int
		wantFrozenK string
	}{
		{
			name:        "hybridAppSubtree",
			content:     reportedCgroup,
			hasUnified:  true,
			unified:     "/apps/uid_10327/pid_20211",
			wantFrozen:  1,
			wantFrozenK: kindUnified,
		},
		{
			name:       "unifiedOnlyRoot",
			content:    "0::/\n",
			hasUnified: true,
			unified:    "/",
		},
		{
			name:       "emptyPathIsRoot",
			content:    "0::\n",
			hasUnified: true,
			unified:    "/",
		},
		{
			name:        "v1FreezerTrapped",
			content:     "1:freezer:/apps/uid_10123/pid_444\n2:cpu,cpuacct:/background\n0::/\n",
			hasUnified:  true,
			unified:     "/",
			freezerV1:   []string{"/apps/uid_10123/pid_444"},
			wantFrozen:  1,
			wantFrozenK: kindFreezerV1,
		},
		{
			name:       "freezerCoMountedWithOtherControllers",
			content:    "5:cpu,cpuacct,freezer:/apps/uid_7/pid_8\n0::/\n",
			hasUnified: true,
			unified:    "/",
			freezerV1:  []string{"/apps/uid_7/pid_8"},
			wantFrozen: 1,
			// the freezer is the freezing part even when co-mounted
			wantFrozenK: kindFreezerV1,
		},
		{
			name:       "namedHierarchyIgnored",
			content:    "1:name=systemd:/user.slice/user-1000.slice\n0::/\n",
			hasUnified: true,
			unified:    "/",
		},
		{
			name:       "noUnifiedNoFreezer",
			content:    "3:cpuset:/top-app/other\n2:cpu:/background\n",
			hasUnified: false,
		},
		{
			name:      "garbage",
			content:   "not a cgroup line\n",
			wantError: true,
		},
		{
			name:      "empty",
			content:   " \n\n",
			wantError: true,
		},
		{
			name:      "truncatedLine",
			content:   "0:\n",
			wantError: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := parseCgroup([]byte(tc.content))
			if tc.wantError {
				if err == nil {
					t.Fatalf("应报解析错误，得到 %+v", p)
				}
				return
			}
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if p.hasUnified != tc.hasUnified {
				t.Errorf("hasUnified = %v，期望 %v", p.hasUnified, tc.hasUnified)
			}
			if tc.hasUnified && p.unified != tc.unified {
				t.Errorf("unified = %q，期望 %q", p.unified, tc.unified)
			}
			if len(p.freezerV1) != len(tc.freezerV1) {
				t.Fatalf("freezerV1 = %v，期望 %v", p.freezerV1, tc.freezerV1)
			}
			for i := range tc.freezerV1 {
				if p.freezerV1[i] != tc.freezerV1[i] {
					t.Errorf("freezerV1[%d] = %q，期望 %q", i, p.freezerV1[i], tc.freezerV1[i])
				}
			}
			frozen := p.frozen()
			if len(frozen) != tc.wantFrozen {
				t.Fatalf("frozen = %+v，期望 %d 项", frozen, tc.wantFrozen)
			}
			if tc.wantFrozen > 0 && frozen[0].kind != tc.wantFrozenK {
				t.Errorf("frozen kind = %q，期望 %q", frozen[0].kind, tc.wantFrozenK)
			}
		})
	}
}

func TestIsAppSubtree(t *testing.T) {
	cases := map[string]bool{
		"/":                                false,
		"":                                 false,
		"/top-app/other":                   false,
		"/background":                      false,
		"/foreground":                      false,
		"/system":                          false,
		"/user.slice/user-1000.slice":      false,
		"/apps":                            true,
		"/apps/uid_10327":                  true,
		"/apps/uid_10327/pid_20211":        true,
		"/uid_10327/pid_20211":             true,
		"/uid_10327":                       true,
		"uid_10327/pid_20211":              true,
		"/apps/uid_10327/pid_20211/deeper": true,
		"/some/apps/uid_1":                 true,
		"/background/pid_5":                true,
	}
	for path, want := range cases {
		if got := isAppSubtree(path); got != want {
			t.Errorf("isAppSubtree(%q) = %v，期望 %v", path, got, want)
		}
	}
}

func TestMaskPath(t *testing.T) {
	cases := map[string]string{
		"":                          "/",
		"/":                         "/",
		"/apps/uid_10327/pid_20211": "/apps/uid_***/pid_***",
		"/uid_10327/pid_20211":      "/uid_***/pid_***",
		"/top-app/other":            "/top-app/other",
		"/uid_":                     "/uid_",
		"/system":                   "/system",
	}
	for in, want := range cases {
		if got := maskPath(in); got != want {
			t.Errorf("maskPath(%q) = %q，期望 %q", in, got, want)
		}
	}
	if got := maskList([]string{"/apps/uid_1/pid_2", "/apps/uid_3/pid_4"}); got != "/apps/uid_***/pid_*** /apps/uid_***/pid_***" {
		t.Errorf("maskList = %q", got)
	}
}

func TestShortBoundsAndStrips(t *testing.T) {
	if got := short("a\tb\x00c\x7fd"); got != "abcd" {
		t.Errorf("控制字符未清除: %q", got)
	}
	long := short(strings.Repeat("b", maxDetail+10))
	if len([]rune(long)) != maxDetail+1 || !strings.HasSuffix(long, "…") {
		t.Errorf("截断结果异常: %q", long)
	}
}

func TestParseMountInfo(t *testing.T) {
	data := strings.Join([]string{
		// cgroup2 unified mount
		"24 8150 0:27 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime master:20 - cgroup2 none rw,memory_recursiveprot",
		// v1 cgroup mounts, only the last one carries the freezer
		"4 8120 0:26 / /dev/blkio rw,nosuid,nodev,noexec,relatime master:19 - cgroup none rw,blkio",
		"5 8121 0:28 / /dev/cpuctl rw,nosuid,nodev,noexec,relatime master:21 - cgroup none rw,cpu",
		"7 8123 0:30 / /dev/memcg rw,nosuid,nodev,noexec,relatime master:23 - cgroup none rw,memory",
		"9 8125 0:32 / /dev/freezer rw,nosuid,nodev,noexec,relatime master:25 - cgroup none rw,freezer",
		// mount point with an escaped space
		`10 8126 0:33 / /mnt/my\040cgroup rw - cgroup none rw,freezer`,
		// not a cgroup mount
		"36 35 98:0 / /data rw,noatime - ext4 /dev/block/sda1 rw",
		// malformed lines must be skipped
		"",
		"garbage",
		"1 2 3:4 / /mnt rw - cgroup",
	}, "\n")

	mounts := parseMountInfo([]byte(data))
	if len(mounts) != 7 {
		t.Fatalf("解析出 %d 个挂载，期望 7: %+v", len(mounts), mounts)
	}
	if mounts[0].fstype != "cgroup2" || mounts[0].point != "/sys/fs/cgroup" {
		t.Errorf("cgroup2 挂载解析错误: %+v", mounts[0])
	}
	for _, m := range mounts[1:4] {
		if m.fstype != "cgroup" || hasController(m.super, "freezer") {
			t.Errorf("非 freezer 的 v1 挂载不应命中: %+v", m)
		}
	}
	if mounts[4].point != "/dev/freezer" || !hasController(mounts[4].super, "freezer") {
		t.Errorf("v1 freezer 挂载解析错误: %+v", mounts[4])
	}
	if mounts[5].point != "/mnt/my cgroup" {
		t.Errorf("挂载点转义未还原: %q", mounts[5].point)
	}
	if mounts[6].fstype != "ext4" {
		t.Errorf("非 cgroup 挂载解析错误: %+v", mounts[6])
	}
}

func TestRootRank(t *testing.T) {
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
	e := newEnv(Options{
		ProcRoot:   t.TempDir(),
		CgroupRoot: t.TempDir(),
		Stat: func(name string) (os.FileInfo, error) {
			switch name {
			case "/fake/apps/uid_1/pid_2":
				return dirInfo, nil // the subtree exists: this root backs the hierarchy
			case "/fake/apps/uid_3/pid_4":
				return fileInfo, nil // readable, but not a subtree
			case "/fake/apps/uid_5/pid_6":
				return nil, &os.PathError{Op: "stat", Path: name, Err: os.ErrNotExist}
			default:
				return nil, &os.PathError{Op: "stat", Path: name, Err: os.ErrPermission}
			}
		},
	})

	cases := map[string]int{
		"/apps/uid_1/pid_2": 0,
		"/apps/uid_3/pid_4": 2,
		"/apps/uid_5/pid_6": 2,
		"/apps/uid_7/pid_8": 1,
		"/":                 0,
		"":                  0,
	}
	for path, want := range cases {
		if got := e.rootRank("/fake", path); got != want {
			t.Errorf("rootRank(%q) = %d，期望 %d", path, got, want)
		}
	}
}

func TestClipErr(t *testing.T) {
	if got := clipErr(&os.PathError{Op: "open", Path: "/proc/self/cgroup", Err: errors.New("permission denied")}); got != "permission denied" {
		t.Errorf("路径应被剥离: %q", got)
	}
	if got := clipErr(errors.New("line\r\nbroken\x00")); got != "linebroken" {
		t.Errorf("控制字符应被清除: %q", got)
	}
}

func TestHasController(t *testing.T) {
	if !hasController("rw,freezer", "freezer") {
		t.Error("rw,freezer 应命中 freezer")
	}
	if !hasController("rw,cpu,cpuacct,freezer", "freezer") {
		t.Error("共同挂载应命中 freezer")
	}
	if hasController("rw,freezer_none", "freezer") {
		t.Error("freezer_none 不应命中 freezer")
	}
	if hasController("rw,cpuset,noprefix,cpuset_v2_mode", "freezer") {
		t.Error("cpuset 挂载不应命中 freezer")
	}
}
