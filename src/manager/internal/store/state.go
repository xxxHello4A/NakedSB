// Package store owns the single NakedSB state file: one JSON document with a
// schema revision, an integrity digest and atomic replacement. There are no
// svc.conf / svc.state / retry_count style side files anymore.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"syscall"
)

// SchemaVersion is the only accepted state schema.
const SchemaVersion = 1

// Auto-update interval bounds, in minutes (same unit and floor as SFA).
const (
	MinAutoUpdateInterval     = 15    // 15 minutes: the lowest allowed value
	MaxAutoUpdateInterval     = 43200 // 30 days
	DefaultAutoUpdateInterval = 1440  // 24 hours
)

// Desired is the user intent. It is never rewritten by network or core failures.
type Desired struct {
	Mode    string `json:"mode,omitempty"`
	Running bool   `json:"running"`
	// Scope is off | all | uid | exclude. In uid mode UIDs are the apps that are
	// taken over, in exclude mode the apps that are left out of the takeover.
	Scope              string `json:"scope"`
	Autostart          bool   `json:"autostart"`
	AutoUpdate         bool   `json:"auto_update"`
	AutoUpdateInterval int    `json:"auto_update_interval,omitempty"` // minutes, 15..43200; omitted when 0 so old digests still verify
	Panel              bool   `json:"panel"`
	UIScale            int    `json:"ui_scale"`
	UIDs               []int  `json:"uids,omitempty"`
	// Tether covers the hotspot / USB sharing interfaces. It is a v0.3.0 field,
	// omitted while false so every v0.2.x document keeps verifying.
	Tether bool `json:"tether,omitempty"`
}

// UIDEntry is a managed application as reported by the WebUI (package/uid/user).
type UIDEntry struct {
	Package string `json:"package"`
	UID     int    `json:"uid"`
	User    int    `json:"user"`
}

// CoreInfo describes the last core process the manager started.
type CoreInfo struct {
	BootID     string `json:"boot_id,omitempty"`
	PID        int    `json:"pid"`
	StartTicks uint64 `json:"start_ticks"`
	StartedAt  int64  `json:"started_at"`
	Version    string `json:"version"`
	Generation int64  `json:"generation"`
}

// ConfigInfo tracks the applied configuration generation.
type ConfigInfo struct {
	SourceSaved bool `json:"source_saved"`
	// SourceVersion is the monotonic version of the saved remote link: every
	// save of a different link advances it, so a download that started against
	// the previous link can be recognised as stale. Absent in older documents
	// (0) and omitted while 0, so their digests still verify.
	SourceVersion int64   `json:"source_version,omitempty"`
	Generation    int64   `json:"generation"`
	UpdatedAt     int64   `json:"updated_at"`
	LastError     *string `json:"last_error"`
}

// NetworkInfo tracks the transparent-proxy data plane.
type NetworkInfo struct {
	State     string  `json:"state"` // down | up | partial | orphan | unknown
	V4        bool    `json:"v4"`
	V6        bool    `json:"v6"`
	Detail    *string `json:"detail"`
	UpdatedAt int64   `json:"updated_at,omitempty"`
}

// RetryBudget is one component's bounded retry state.
type RetryBudget struct {
	Attempts int     `json:"attempts"`
	NextAt   int64   `json:"next_at"`
	Reason   *string `json:"reason"`
}

// Retry holds the two independent budgets (core and network takeover).
type Retry struct {
	Core    RetryBudget `json:"core"`
	Network RetryBudget `json:"network"`
}

// Monitors reports event source health.
type Monitors struct {
	Netlink    string `json:"netlink"` // up | limited | failed
	Inotify    string `json:"inotify"` // up | failed
	Supervisor bool   `json:"supervisor"`
}

// State is the whole persistent document.
type State struct {
	Schema       int         `json:"schema"`
	Revision     int64       `json:"revision"`
	Desired      Desired     `json:"desired"`
	Core         CoreInfo    `json:"core"`
	Config       ConfigInfo  `json:"config"`
	Network      NetworkInfo `json:"network"`
	Retry        Retry       `json:"retry"`
	Monitors     Monitors    `json:"monitors"`
	UIDEntries   []UIDEntry  `json:"uid_entries,omitempty"`
	LastVerified int64       `json:"last_verified"`
	Digest       string      `json:"digest,omitempty"`
}

// Default returns a fresh state with safe defaults.
func Default() State {
	return State{
		Schema: SchemaVersion,
		Desired: Desired{
			Mode:               "hybrid",
			Running:            false,
			Scope:              "off",
			UIScale:            100,
			AutoUpdateInterval: DefaultAutoUpdateInterval,
		},
		Network:  NetworkInfo{State: "down"},
		Monitors: Monitors{Netlink: "failed", Inotify: "failed"},
	}
}

// normalizeUIDs cleans a managed-app UID list: only positive ids, de-duplicated
// and sorted, so two equivalent intents always serialize to the same bytes.
func normalizeUIDs(uids []int) []int {
	if len(uids) == 0 {
		return nil
	}
	seen := make(map[int]bool, len(uids))
	out := make([]int, 0, len(uids))
	for _, u := range uids {
		if u <= 0 || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Ints(out)
	return out
}

func (s *State) normalize() {
	if s.Schema != SchemaVersion {
		s.Schema = SchemaVersion
	}
	if s.Desired.Mode == "" {
		s.Desired.Mode = "tproxy"
	} // pre-0.2.4 state
	switch s.Desired.Scope {
	case "off", "all", "uid", "exclude":
	default:
		s.Desired.Scope = "off"
	}
	s.Desired.UIDs = normalizeUIDs(s.Desired.UIDs)
	switch s.Desired.Scope {
	case "off", "all":
		s.Desired.UIDs = nil
	case "uid":
		// An empty takeover list is no takeover at all.
		if len(s.Desired.UIDs) == 0 {
			s.Desired.Scope = "off"
		}
	case "exclude":
		// Excluding nothing is the same as taking over everything.
		if len(s.Desired.UIDs) == 0 {
			s.Desired.Scope = "all"
			s.Desired.UIDs = nil
		}
	}
	if s.Desired.UIScale < 80 || s.Desired.UIScale > 120 {
		s.Desired.UIScale = 100
	}
	// Missing in an older state.json (0) or out of range → the 24h default.
	if s.Desired.AutoUpdateInterval < MinAutoUpdateInterval || s.Desired.AutoUpdateInterval > MaxAutoUpdateInterval {
		s.Desired.AutoUpdateInterval = DefaultAutoUpdateInterval
	}
	switch s.Network.State {
	case "down", "up", "partial", "orphan", "unknown":
	default:
		s.Network.State = "down"
	}
	switch s.Monitors.Netlink {
	case "up", "limited", "failed":
	default:
		s.Monitors.Netlink = "failed"
	}
	switch s.Monitors.Inotify {
	case "up", "failed":
	default:
		s.Monitors.Inotify = "failed"
	}
	if s.Revision < 0 {
		s.Revision = 0
	}
	// The source version only ever moves forward; a negative value cannot come
	// from a manager and is clamped instead of trusted.
	if s.Config.SourceVersion < 0 {
		s.Config.SourceVersion = 0
	}
}

func (s State) payload() ([]byte, error) {
	c := s
	c.Digest = ""
	return json.Marshal(c)
}

func digestOf(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// Marshal renders the state (with digest) as indented JSON.
func (s State) Marshal() ([]byte, error) {
	return s.seal()
}

// seal normalizes, stamps the digest and serializes the document. Pointer
// receiver so Save can return a State whose in-memory Digest matches the file.
func (s *State) seal() ([]byte, error) {
	s.normalize()
	body, err := s.payload()
	if err != nil {
		return nil, err
	}
	s.Digest = digestOf(body)
	out, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Unmarshal validates schema, digest and field ranges. A document whose digest
// does not match is rejected: callers must fail closed instead of guessing.
func Unmarshal(data []byte) (State, error) {
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return Default(), fmt.Errorf("状态文件不是合法 JSON: %w", err)
	}
	if s.Schema != SchemaVersion {
		return Default(), fmt.Errorf("状态文件 schema=%d，仅支持 %d", s.Schema, SchemaVersion)
	}
	want := s.Digest
	if want == "" {
		return Default(), errors.New("状态文件缺少校验和")
	}
	{
		body, err := s.payload()
		if err != nil {
			return Default(), err
		}
		if got := digestOf(body); got != want {
			return Default(), errors.New("状态文件校验和不匹配")
		}
	}
	s.normalize()
	if s.Desired.Mode != "hybrid" && s.Desired.Mode != "tproxy" {
		return Default(), errors.New("无法识别透明代理模式")
	}
	return s, nil
}

// Load reads the state file. A missing file yields the default state.
func Load(path string) (State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Default(), nil
		}
		return Default(), err
	}
	return Unmarshal(data)
}

// Save atomically replaces the state file and bumps the revision.
func Save(path string, s State) (State, error) {
	s.Revision++
	data, err := s.seal()
	if err != nil {
		return s, err
	}
	if err := WriteFileAtomic(path, data, 0o600); err != nil {
		return s, err
	}
	return s, nil
}

// WriteFileAtomic writes data through a same-directory temp file, fsyncs it and
// renames it into place. Used for state, config, effective config and leases.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".nakedsb-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// Lock is the single-writer advisory lock. The fd is owned by the daemon for
// its whole lifetime; the kernel releases it when the process dies.
type Lock struct {
	f *os.File
}

// AcquireLock takes the exclusive lock without blocking.
func AcquireLock(path string) (*Lock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("另一个管理器已持有锁: " + path)
	}
	return &Lock{f: f}, nil
}

// Release drops the lock.
func (l *Lock) Release() {
	if l == nil || l.f == nil {
		return
	}
	_ = syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	_ = l.f.Close()
	l.f = nil
}

// WithLock runs fn while holding the single-writer lock. It is the same flock
// the daemon holds for its whole lifetime, so a one-shot client that wants to
// write offline (sb panel, sb scope, sb save-url, uninstall) uses exactly the
// same discipline and never races the daemon or another client: the lock is
// advisory, process-independent and released by the kernel if the client dies.
func WithLock(path string, fn func() error) error {
	l, err := AcquireLock(path)
	if err != nil {
		return err
	}
	defer l.Release()
	return fn()
}

// Update is a locked read-modify-write of the state file: it takes the lock,
// loads the current document (a missing file yields the defaults), applies fn
// and writes the result atomically with a bumped revision. It fails instead of
// racing when another process holds the lock; fn returning an error leaves the
// file untouched.
func Update(lockPath, statePath string, fn func(*State) error) (State, error) {
	var out State
	err := WithLock(lockPath, func() error {
		st, err := Load(statePath)
		if err != nil {
			return err
		}
		if err := fn(&st); err != nil {
			return err
		}
		saved, err := Save(statePath, st)
		if err != nil {
			return err
		}
		out = saved
		return nil
	})
	return out, err
}
