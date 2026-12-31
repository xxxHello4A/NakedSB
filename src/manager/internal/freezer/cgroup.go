package freezer

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// placements is the parsed freezer-relevant membership of one process, read
// from a /proc/<pid>/cgroup file.
//
// cgroup v2 (unified) appears as the single line "0::<path>". The Android
// freezer lives either in that unified hierarchy (/apps/uid_XXXX/pid_YYYY or
// /uid_XXXX/pid_YYYY) or, on kernels that keep the freezer on v1, in the
// hierarchy whose controller list contains "freezer". Other v1 hierarchies
// (cpu, blkio, cpuset, memory, name=systemd, ...) are parsed only to be
// ignored: this package never writes them.
type placements struct {
	hasUnified bool
	unified    string
	freezerV1  []string
}

// placement is one freezer-relevant membership.
type placement struct {
	kind string
	path string
}

// parseCgroup parses the "hierarchy-ID:controllers:path" lines of
// /proc/<pid>/cgroup. A malformed or empty file is an error: an unreadable
// membership must never be mistaken for a safe one.
func parseCgroup(data []byte) (placements, error) {
	var p placements
	lines := 0
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			return placements{}, fmt.Errorf("cgroup 行格式非法: %q", short(line))
		}
		id, controllers, path := parts[0], parts[1], parts[2]
		if path == "" {
			path = "/"
		}
		lines++
		if id == "0" && controllers == "" {
			// The unique unified (cgroup v2) hierarchy line.
			p.hasUnified = true
			p.unified = path
			continue
		}
		for _, c := range strings.Split(controllers, ",") {
			if c == "freezer" {
				p.freezerV1 = append(p.freezerV1, path)
				break
			}
		}
	}
	if lines == 0 {
		return placements{}, errors.New("cgroup 文件为空")
	}
	return p, nil
}

// frozen lists the memberships that would freeze the process: any unified or
// v1 freezer path inside an Android app subtree.
func (p placements) frozen() []placement {
	var out []placement
	if p.hasUnified && isAppSubtree(p.unified) {
		out = append(out, placement{kind: kindUnified, path: p.unified})
	}
	for _, f := range p.freezerV1 {
		if isAppSubtree(f) {
			out = append(out, placement{kind: kindFreezerV1, path: f})
		}
	}
	return out
}

// frozenOf lists the still-trapped paths of one hierarchy kind.
func (p placements) frozenOf(kind string) []string {
	var out []string
	for _, pl := range p.frozen() {
		if pl.kind == kind {
			out = append(out, pl.path)
		}
	}
	return out
}

// describeFrozen summarises the trapped memberships for an error message.
func (p placements) describeFrozen() string {
	var parts []string
	if p.hasUnified && isAppSubtree(p.unified) {
		parts = append(parts, kindUnified+" "+maskPath(p.unified))
	}
	var v1 []string
	for _, f := range p.freezerV1 {
		if isAppSubtree(f) {
			v1 = append(v1, f)
		}
	}
	if len(v1) > 0 {
		parts = append(parts, kindFreezerV1+" "+maskList(v1))
	}
	return strings.Join(parts, "，")
}

// describeSafe summarises a safe membership for Inspect's detail sentence.
func (p placements) describeSafe() string {
	if !p.hasUnified && len(p.freezerV1) == 0 {
		return "未发现可识别的应用冻结层级"
	}
	var parts []string
	if p.hasUnified {
		parts = append(parts, kindUnified+" "+maskPath(p.unified))
	}
	if len(p.freezerV1) > 0 {
		parts = append(parts, kindFreezerV1+" "+maskList(p.freezerV1))
	}
	return "不在应用冻结子树（" + strings.Join(parts, "，") + "）"
}

// isAppSubtree reports whether a cgroup path is an Android app subtree, the
// unit the cached-app freezer freezes as a whole.
//
// Recognised shapes: /apps/uid_10327/pid_20211 and /apps/..., the older
// /uid_10327/pid_20211 form, and any path with a uid_*/pid_* segment. Everything
// else — "/", "/top-app/other", "/background", "/user.slice/...", "/system/..." —
// is not an app freezer subtree and is left alone.
func isAppSubtree(path string) bool {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return false
	}
	for i, seg := range strings.Split(trimmed, "/") {
		switch {
		case i == 0 && seg == "apps":
			return true
		case strings.HasPrefix(seg, "uid_"), strings.HasPrefix(seg, "pid_"):
			return true
		}
	}
	return false
}

// maxDetail bounds every path or error fragment echoed into a message, so a
// hostile or corrupt cgroup file cannot flood a log line.
const maxDetail = 64

// short strips non-printable characters and truncates a fragment.
func short(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	out := []rune(b.String())
	if len(out) > maxDetail {
		return string(out[:maxDetail]) + "…"
	}
	return string(out)
}

// maskPath renders a cgroup path with the numeric uid and pid masked, so a
// diagnostic line proves which subtree trapped the process without copying
// process identity into logs or reports.
func maskPath(path string) string {
	if path == "" {
		return "/"
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for i, seg := range segs {
		for _, prefix := range []string{"uid_", "pid_"} {
			if strings.HasPrefix(seg, prefix) && len(seg) > len(prefix) {
				segs[i] = prefix + "***"
			}
		}
	}
	return short("/" + strings.Join(segs, "/"))
}

// maskList is maskPath over several paths of one hierarchy.
func maskList(paths []string) string {
	masked := make([]string, 0, len(paths))
	for _, p := range paths {
		masked = append(masked, maskPath(p))
	}
	return short(strings.Join(masked, " "))
}

// clipErr renders an OS error without the path os.PathError repeats (the
// caller already names the file) and keeps it printable.
func clipErr(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Err != nil {
		return short(pe.Err.Error())
	}
	return short(err.Error())
}

// parseMountInfo extracts the fields this package needs from mountinfo lines:
//
//	36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,noexec
//
// Field 5 is the mount point, and the fields after the "-" separator are the
// filesystem type, source and super options. Mount points escape space, tab,
// newline and backslash as octal sequences.
func parseMountInfo(data []byte) []mount {
	var out []mount
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 7 {
			continue
		}
		sep := -1
		for i, field := range f {
			if field == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+3 >= len(f) {
			continue
		}
		out = append(out, mount{
			point:  unescapeMount(f[4]),
			fstype: f[sep+1],
			super:  f[sep+3],
		})
	}
	return out
}

// mountEscaper decodes the octal escapes mountinfo uses in mount points.
var mountEscaper = strings.NewReplacer(
	`\040`, " ",
	`\011`, "\t",
	`\012`, "\n",
	`\134`, `\`,
)

func unescapeMount(s string) string { return mountEscaper.Replace(s) }

// hasController reports whether a comma separated super-options list contains
// the given controller, e.g. "rw,freezer" for a cgroup v1 freezer mount.
func hasController(super, name string) bool {
	for _, token := range strings.Split(super, ",") {
		if token == name {
			return true
		}
	}
	return false
}

// existingFile reports whether a candidate cgroup file may be written: it must
// already exist and must not be a directory. A stat that fails with anything
// other than "does not exist" counts as unknown rather than absent, because
// SELinux can deny stat on /sys/fs/cgroup for an unprivileged context while the
// privileged daemon can still write the file. The write attempt and the
// read-back that follows are the authority; Prepare never creates a file.
func existingFile(st os.FileInfo, err error) bool {
	switch {
	case err == nil:
		return st != nil && !st.IsDir()
	case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return false
	default:
		return true
	}
}
