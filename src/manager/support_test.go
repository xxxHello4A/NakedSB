package main

import (
	"context"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/events"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

// testPaths builds a complete, isolated data layout under t.TempDir().
func testPaths(t *testing.T) config.Paths {
	t.Helper()
	root := t.TempDir()
	p := config.Paths{
		TestRoot:  root,
		ModuleDir: root + "/data/adb/modules/NakedSB",
		DataRoot:  root + "/data/adb/sing-box",
		ProcDir:   root + "/proc",
	}
	p.BinDir = p.DataRoot + "/bin"
	p.Core = p.BinDir + "/sing-box"
	p.CoreBak = p.Core + ".bak"
	p.CoreNew = p.Core + ".new"
	p.ConfigDir = p.DataRoot + "/config"
	p.Config = p.ConfigDir + "/config.json"
	p.ConfigNew = p.Config + ".new"
	p.ConfigBak = p.Config + ".bak"
	p.Remote = p.ConfigDir + "/remote.url"
	p.PanelKey = p.ConfigDir + "/panel.key"
	p.CacheDir = p.DataRoot + "/cache"
	p.CacheDB = p.CacheDir + "/cache.db"
	p.LogsDir = p.DataRoot + "/logs"
	p.RunDir = p.DataRoot + "/run"
	p.State = p.RunDir + "/state.json"
	p.Effective = p.RunDir + "/effective.json"
	p.Socket = p.RunDir + "/sb.sock"
	p.Lock = p.RunDir + "/manager.lock"
	p.Lease = p.RunDir + "/netrules-lease.json"
	p.UIDir = p.DataRoot + "/ui"
	p.UIIndex = p.UIDir + "/index.html"
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	return p
}

// fastTimers shortens the bounded waits so tests never sit on a 3s timeout.
func fastTimers(t *testing.T) {
	t.Helper()
	ow, ov, ok := listenerWait, verifyDelay, orphanKillWait
	listenerWait = 150 * time.Millisecond
	verifyDelay = 60 * time.Millisecond
	orphanKillWait = 30 * time.Millisecond
	t.Cleanup(func() { listenerWait, verifyDelay, orphanKillWait = ow, ov, ok })
}

// Use an explicit clean-room network model. Unit tests never fall back to host iptables.
func newTestDaemon(t *testing.T, p config.Paths, withCore bool) *daemon {
	return newTestDaemonWith(t, p, withCore, newFakeDataPlane())
}

// newTestDaemonWith builds a daemon over an injected data plane.
func newTestDaemonWith(t *testing.T, p config.Paths, withCore bool, dp dataPlane) *daemon {
	t.Helper()
	d := newDaemon(p)
	d.log = NewLogger(p.LogsDir)
	d.newNetlink = func() (netlinkWatcher, error) { return newFakeNetlink(), nil }
	d.nr = dp
	d.sigCh = make(chan os.Signal, 1)
	d.checkCore = func(path string, opts core.Options) (*core.Info, error) {
		return &core.Info{Path: path, Version: "1.14.10", VersionKnown: true, ELF: "ELF64 LSB AArch64"}, nil
	}
	opts := core.SupOptions{CorePath: p.Core, DataRoot: p.DataRoot, ConfigPath: p.Effective, ProcRoot: p.ProcDir}
	if withCore {
		// Start a real short-lived process instead of the (absent) core binary,
		// so supervisor Running/Wait/Stop behave exactly as in production.
		opts.Start = func(cmd *exec.Cmd) error {
			real := exec.Command("/bin/sleep", "30")
			if err := real.Start(); err != nil {
				return err
			}
			cmd.Process = real.Process
			return nil
		}
	}
	d.sup = core.NewSupervisor(opts)
	d.coreExitCh = d.sup.Exits()
	t.Cleanup(func() {
		d.shutdownCore(core.ReasonDaemonExit)
		d.sup.Close()
	})
	return d
}

func writeTestConfig(t *testing.T, p config.Paths) {
	t.Helper()
	if err := os.WriteFile(p.Config, []byte(testConfig), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readState(t *testing.T, p config.Paths) store.State {
	t.Helper()
	st, err := store.Load(p.State)
	if err != nil {
		t.Fatalf("读取状态失败: %v", err)
	}
	return st
}

// --------------------------------------------------------------- fake data plane

// fakeDataPlane is a deterministic dataPlane: it records every write and lets a
// test decide what Apply/Remove/Status answer.
type fakeDataPlane struct {
	mu        sync.Mutex
	applyErr  error
	removeErr error
	status    *netrules.Status
	probe     netrules.ProbeResult
	listeners bool
	applies   []netrules.Scope
	removes   int
	statuses  int
	// statusHook runs inside Status before the answer is produced (slow reads).
	statusHook func()
}

func newFakeDataPlane() *fakeDataPlane {
	return &fakeDataPlane{
		status:    statusOf("up", "all"),
		probe:     netrules.ProbeResult{State: "ready", LAN4: []string{"192.168.1.0/24"}},
		listeners: true,
	}
}

func statusOf(state, scope string) *netrules.Status {
	return &netrules.Status{State: state, Scope: scope, Lease: "active", Mark: "0x10000000", Table: 7100, Pref: 6800}
}

func (f *fakeDataPlane) Probe(ctx context.Context) (*netrules.ProbeResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.probe
	return &p, nil
}

func (f *fakeDataPlane) Apply(ctx context.Context, scope netrules.Scope) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applies = append(f.applies, scope)
	return f.applyErr
}

func (f *fakeDataPlane) Remove(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removes++
	return f.removeErr
}

func (f *fakeDataPlane) Status(ctx context.Context) (*netrules.Status, error) {
	f.mu.Lock()
	f.statuses++
	st := f.status
	hook := f.statusHook
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	if st == nil {
		return nil, nil
	}
	c := *st
	return &c, nil
}

func (f *fakeDataPlane) setStatusHook(fn func()) {
	f.mu.Lock()
	f.statusHook = fn
	f.mu.Unlock()
}

func (f *fakeDataPlane) scopes() []netrules.Scope {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]netrules.Scope(nil), f.applies...)
}

func (f *fakeDataPlane) setStatusDetail(state, scope, problem string, detail []string) {
	f.mu.Lock()
	st := statusOf(state, scope)
	st.Problem = problem
	st.Detail = detail
	f.status = st
	f.mu.Unlock()
}

func (f *fakeDataPlane) ListenersReady(v4, v6 bool) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listeners
}

func (f *fakeDataPlane) applyCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.applies)
}

func (f *fakeDataPlane) removeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.removes
}

func (f *fakeDataPlane) setStatus(state, scope string) {
	f.mu.Lock()
	f.status = statusOf(state, scope)
	f.mu.Unlock()
}

func (f *fakeDataPlane) setApplyErr(err error) {
	f.mu.Lock()
	f.applyErr = err
	f.mu.Unlock()
}

func (f *fakeDataPlane) setRemoveErr(err error) {
	f.mu.Lock()
	f.removeErr = err
	f.mu.Unlock()
}

func (f *fakeDataPlane) setLAN4(lan []string) {
	f.mu.Lock()
	f.probe.LAN4 = lan
	f.mu.Unlock()
}

// ---------------------------------------------------------------- fake netlink

// fakeNetlink stands in for internal/events.Watcher: the daemon only uses this
// surface, so the watcher's own rebuild policy is exercised in internal/events
// and the daemon's reaction to it here.
type fakeNetlink struct {
	ch       chan events.Event
	mu       sync.Mutex
	st       events.WatcherStatus
	verified int
	closed   bool
}

func newFakeNetlink() *fakeNetlink {
	return &fakeNetlink{ch: make(chan events.Event, 8), st: events.WatcherStatus{State: events.StateUp}}
}

func (f *fakeNetlink) Run() {}

func (f *fakeNetlink) Events() <-chan events.Event { return f.ch }

func (f *fakeNetlink) Status() events.WatcherStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st
}

func (f *fakeNetlink) NeedRebuild() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st.Rebuild
}

func (f *fakeNetlink) MarkVerified() {
	f.mu.Lock()
	f.verified++
	f.st.Verify = false
	if f.st.State == events.StateLimited {
		f.st.State = events.StateUp
	}
	f.mu.Unlock()
}

func (f *fakeNetlink) Suppress(until time.Time) {}

func (f *fakeNetlink) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

func (f *fakeNetlink) setStatus(st events.WatcherStatus) {
	f.mu.Lock()
	f.st = st
	f.mu.Unlock()
}

func (f *fakeNetlink) verifyCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.verified
}

// drainLoop serves operation results until done reports true (or the timeout).
func drainLoop(t *testing.T, d *daemon, done func() bool, timeout time.Duration) {
	t.Helper()
	deadline := time.After(timeout)
	for {
		if done() {
			return
		}
		select {
		case op := <-d.opCh:
			d.onOpDone(op)
		case <-deadline:
			t.Fatal("等待后台操作完成超时")
		case <-time.After(5 * time.Millisecond):
		}
	}
}
