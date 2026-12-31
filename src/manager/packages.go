// Package admission: the WebUI proposes managed applications as
// [{package, uid, user}] entries, but a uid is only an Android implementation
// detail that changes on reinstall, restore or user switch. The manager never
// trusts what the WebUI sends: before an entry is accepted as a takeover target
// it is verified against the package service of the running Android user with
// one fixed, time-limited, read-only command.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

// packagesCommand is the fixed Android package service entry point. It is never
// resolved through PATH or the environment: NakedSB is a root module and must
// not let a replaced command answer for the system. It is a var only so tests
// can point it at a stand-in script.
var packagesCommand = "/system/bin/cmd"

// packagesTimeout bounds one `cmd package list packages -U --user N` read.
// The verb is read-only and cheap; a hung binder call must never stall the
// admission path (or a test) beyond this window.
var packagesTimeout = 4 * time.Second

// packagesMaxOutput caps the captured listing (a device has a few thousand
// packages; anything larger is not a package listing).
var packagesMaxOutput = 1 << 20

// packagesRunner performs the per-user read. Tests replace it to simulate a
// device without touching Android.
var packagesRunner = runPackagesCommand

// packageError is the structured failure of the admission check. Stage/Cause/
// Hint match the CLI ErrorInfo contract so a call site can report it verbatim.
type packageError struct {
	Stage string
	Cause string
	Hint  string
}

func (e *packageError) Error() string { return e.Cause }

// packageErrorInfo maps a validatePackages error to the CLI error shape. The
// call site is a single line:
//
//	if err := validatePackages(entries); err != nil {
//	        return fail("scope-apps", packageErrorInfo(err))
//	}
func packageErrorInfo(err error) *ErrorInfo {
	if err == nil {
		return nil
	}
	var pe *packageError
	if errors.As(err, &pe) {
		return &ErrorInfo{Stage: pe.Stage, Cause: pe.Cause, Hint: pe.Hint, Retryable: false}
	}
	return &ErrorInfo{Stage: "packages", Cause: err.Error(), Retryable: false}
}

// installedPackage is one package of one Android user as reported by the system.
type installedPackage struct {
	Package string
	UID     int
	User    int
}

// validPackageName accepts an Android package name and nothing else, so the
// value can never be interpreted as an argument or a second command.
func validPackageName(name string) bool {
	if len(name) < 2 || len(name) > 120 {
		return false
	}
	segments := strings.Split(name, ".")
	if len(segments) < 2 {
		return false
	}
	for _, seg := range segments {
		if seg == "" {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_':
			default:
				return false
			}
		}
	}
	return true
}

// packagesCmdline builds the fixed argv for one Android user. The user id is
// the only variable part and must be a non-negative integer.
func packagesCmdline(user int) ([]string, error) {
	if user < 0 || user > 999 {
		return nil, &packageError{
			Stage: "packages.invalid",
			Cause: fmt.Sprintf("Android 用户 ID 不合法: %d", user),
			Hint:  "应用条目必须带正确的 Android 用户 ID（主用户为 0）",
		}
	}
	return []string{packagesCommand, "package", "list", "packages", "-U", "--user", strconv.Itoa(user)}, nil
}

// runPackagesCommand is the real, bounded read. It fails closed: a missing
// command, a non-zero exit, an oversized listing or a timeout all return an
// error and no partial result.
func runPackagesCommand(ctx context.Context, user int) ([]byte, error) {
	argv, err := packagesCmdline(user)
	if err != nil {
		return nil, err
	}
	if _, statErr := os.Stat(packagesCommand); statErr != nil {
		return nil, &packageError{
			Stage: "packages.read",
			Cause: "找不到 " + packagesCommand,
			Hint:  "仅真实 Android 设备可核验应用归属；处理后再应用接管范围",
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, packagesTimeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	var out bytes.Buffer
	cmd.Stdout = &limitedWriter{buf: &out, limit: packagesMaxOutput}
	cmd.Stderr = nil
	// A hung child may leave a descendant holding the output pipe; WaitDelay
	// bounds that wait so the deadline really ends the read.
	cmd.WaitDelay = packagesTimeout / 4
	if err := cmd.Run(); err != nil {
		var pe *packageError
		if errors.As(err, &pe) {
			return nil, pe
		}
		if runCtx.Err() == context.DeadlineExceeded {
			return nil, &packageError{
				Stage: "packages.read",
				Cause: fmt.Sprintf("读取用户 %d 的包列表超时（%s）", user, packagesTimeout),
				Hint:  "系统包服务无响应，稍后重试",
			}
		}
		return nil, &packageError{
			Stage: "packages.read",
			Cause: fmt.Sprintf("读取用户 %d 的包列表失败: %v", user, err),
			Hint:  "检查 root 权限后重试",
		}
	}
	if err := runCtx.Err(); err != nil {
		return nil, &packageError{
			Stage: "packages.read",
			Cause: fmt.Sprintf("读取用户 %d 的包列表超时（%s）", user, packagesTimeout),
			Hint:  "系统包服务无响应，稍后重试",
		}
	}
	return out.Bytes(), nil
}

// limitedWriter stops a runaway listing instead of buffering it.
type limitedWriter struct {
	buf   *bytes.Buffer
	limit int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.limit {
		return 0, &packageError{
			Stage: "packages.read",
			Cause: "包列表输出超过上限",
			Hint:  "系统包服务返回异常内容，稍后重试",
		}
	}
	return w.buf.Write(p)
}

// parsePackageList parses `cmd package list packages -U --user N` output. The
// documented shape is one `package:<name> uid:<uid>` record per line; extra
// fields are ignored, unparsable lines are skipped (the listing of a real
// device may contain header noise), and a listing with no records at all is an
// error rather than an empty world.
func parsePackageList(user int, out []byte) ([]installedPackage, error) {
	var list []installedPackage
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		var name string
		uid := -1
		for _, field := range strings.Fields(line) {
			switch {
			case strings.HasPrefix(field, "package:"):
				name = strings.TrimPrefix(field, "package:")
			case strings.HasPrefix(field, "uid:"):
				if v, err := strconv.Atoi(strings.TrimPrefix(field, "uid:")); err == nil {
					uid = v
				}
			}
		}
		if name == "" || !validPackageName(name) || uid <= 0 {
			continue
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		list = append(list, installedPackage{Package: name, UID: uid, User: user})
	}
	if len(list) == 0 {
		return nil, &packageError{
			Stage: "packages.read",
			Cause: fmt.Sprintf("用户 %d 的包列表为空或无法解析", user),
			Hint:  "系统包服务返回了无法识别的输出，稍后重试",
		}
	}
	return list, nil
}

// validatePackages is the admission check for the managed-application list. It
// resolves every entry by package name + Android user against the system and
// returns a non-nil error when at least one entry is unsafe:
//
//   - the package no longer exists for that user (uninstalled / switched user),
//   - the package exists but its uid changed (reinstall changed the app id),
//   - the uid is shared with other packages (sharedUserId: scoping by uid would
//     proxy traffic the user never selected),
//   - two entries claim the same uid for different packages.
//
// It never rewrites the entries and never falls back to a stale uid: a failure
// means "do not apply", and the WebUI has to show the difference and ask again.
func validatePackages(entries []store.UIDEntry) error {
	if len(entries) == 0 {
		return nil
	}
	users := make([]int, 0, len(entries))
	userSeen := map[int]bool{}
	for _, e := range entries {
		if !validPackageName(e.Package) {
			return &packageError{
				Stage: "packages.invalid",
				Cause: fmt.Sprintf("包名不合法: %q", e.Package),
				Hint:  "应用条目必须是 {package, uid, user}",
			}
		}
		if e.UID <= 0 || e.UID > 99999999 {
			return &packageError{
				Stage: "packages.invalid",
				Cause: fmt.Sprintf("%s 的 UID 不合法: %d", e.Package, e.UID),
				Hint:  "应用条目必须带系统分配的 UID",
			}
		}
		if e.User < 0 || e.User > 999 {
			return &packageError{
				Stage: "packages.invalid",
				Cause: fmt.Sprintf("%s 的 Android 用户不合法: %d", e.Package, e.User),
				Hint:  "应用条目必须带正确的 Android 用户 ID（主用户为 0）",
			}
		}
		if !userSeen[e.User] {
			userSeen[e.User] = true
			users = append(users, e.User)
		}
	}
	if len(users) > 8 {
		return &packageError{Stage: "packages.invalid", Cause: "应用跨越过多用户"}
	}
	sort.Ints(users)

	// One bounded read per Android user, never one read per entry. Each user
	// gets its own deadline: one slow user must not consume the budget of the
	// next one.
	byUser := map[int]map[string]installedPackage{}
	uidOwners := map[int]map[int][]string{}
	for _, user := range users {
		ctx, cancel := context.WithTimeout(context.Background(), packagesTimeout)
		raw, err := packagesRunner(ctx, user)
		cancel()
		if err != nil {
			return err
		}
		list, err := parsePackageList(user, raw)
		if err != nil {
			return err
		}
		pkgs := make(map[string]installedPackage, len(list))
		owners := map[int][]string{}
		for _, it := range list {
			pkgs[it.Package] = it
			owners[it.UID] = append(owners[it.UID], it.Package)
		}
		byUser[user] = pkgs
		uidOwners[user] = owners
	}

	type uidKey struct{ user, uid int }
	claimed := map[uidKey]string{}
	for _, e := range entries {
		inst, ok := byUser[e.User][e.Package]
		if !ok {
			return &packageError{
				Stage: "packages.missing",
				Cause: fmt.Sprintf("应用 %s 在 Android 用户 %d 中已不存在", e.Package, e.User),
				Hint:  "应用已卸载或已移到其它用户；在 WebUI 重新选择应用后再应用",
			}
		}
		if inst.UID != e.UID {
			return &packageError{
				Stage: "packages.uid_changed",
				Cause: fmt.Sprintf("应用 %s（用户 %d）的 UID 已从 %d 变为 %d", e.Package, e.User, e.UID, inst.UID),
				Hint:  "UID 由系统重新分配，不会沿用旧值；在 WebUI 重新确认该应用后再应用",
			}
		}
		if owners := uidOwners[e.User][e.UID]; len(owners) > 1 {
			return &packageError{
				Stage: "packages.shared_uid",
				Cause: fmt.Sprintf("应用 %s（用户 %d）与 %s 共用 UID %d", e.Package, e.User, strings.Join(otherOwners(owners, e.Package), "、"), e.UID),
				Hint:  "共享 UID 无法只接管单个应用，不擅自套用；请改用其它范围",
			}
		}
		key := uidKey{user: e.User, uid: e.UID}
		if prev, dup := claimed[key]; dup && prev != e.Package {
			return &packageError{
				Stage: "packages.shared_uid",
				Cause: fmt.Sprintf("%s 与 %s（用户 %d）使用了同一个 UID %d", prev, e.Package, e.User, e.UID),
				Hint:  "同一 UID 只能对应一个应用，请重新选择",
			}
		}
		claimed[key] = e.Package
	}
	return nil
}

// otherOwners lists the packages sharing a uid, excluding the entry itself.
func otherOwners(owners []string, self string) []string {
	var out []string
	for _, p := range owners {
		if p != self {
			out = append(out, p)
		}
	}
	return out
}

// sameUIDList compares two normalized UID lists element by element.
func sameUIDList(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Verify again on takeover, not just on save: Android can recycle a UID. Both
// list scopes (uid and exclude) are backed by the saved entries, so the scope
// the data plane is asked to install must be exactly the one those entries
// derive.
func (d *daemon) revalidateScope(scope netrules.Scope) error {
	entries := d.st.UIDEntries
	uids, _ := normalizeUIDEntries(entries)
	want := normalizeUIDList(uids)
	if len(want) == 0 || !sameUIDList(want, normalizeUIDList(scope.UIDs)) {
		return &netrules.Error{Stage: "packages.identity", Kind: netrules.KindConflict, Cause: "范围缺少对应的包名和用户", Hint: "重新选择指定应用"}
	}
	if err := validatePackages(entries); err != nil {
		e := packageErrorInfo(err)
		return &netrules.Error{Stage: e.Stage, Kind: netrules.KindConflict, Cause: e.Cause, Hint: e.Hint, Retryable: e.Stage == "packages.read"}
	}
	return nil
}
