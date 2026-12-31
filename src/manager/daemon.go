// The daemon is the single resident process: one event loop, one state writer,
// one serialised network writer. Every other root-package file is a part of it:
//
//	daemon.go     initialisation, event loop, single state writer
//	lifecycle.go  core process lifecycle, start/stop/restart, module events
//	recovery.go   abnormal-exit state machine and the two retry budgets
//	network.go    netlink events, data plane apply/remove, verification
//	update.go     configuration update transaction, verify window, rollback
//	commands.go   CLI/IPC request handling, slow reads off the event loop
//	status.go     health computation and diagnostics documents
//	local.go      offline (no daemon) read-only and write paths
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/events"
	"nakedsb.local/manager/internal/freezer"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

// Retry budgets from the architecture contract. The core restart budget and the
// network takeover budget are independent: a healthy core never reopens the
// network budget, and ordinary events never reopen either.
var (
	coreBackoff  = []time.Duration{1 * time.Second, 3 * time.Second, 10 * time.Second}
	netBackoff   = []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second}
	stableWindow = 20 * time.Second
	// verifyDelay is how long a freshly started core must survive with a new
	// configuration before the update counts as verified (resolved by the
	// single one-shot timer, never by polling).
	verifyDelay = 1500 * time.Millisecond
	// listenerWait bounds the "core is ready" wait during start/restart/recover.
	listenerWait = 90 * time.Second
	// orphanKillWait bounds the wait for a leftover core to exit after SIGTERM.
	orphanKillWait = 1 * time.Second
)

// dataPlane is the part of internal/netrules the daemon drives. It is an
// interface so the event loop's behaviour (budgets, verification, recover) can
// be tested against a deterministic data plane.
type dataPlane interface {
	Probe(ctx context.Context) (*netrules.ProbeResult, error)
	Apply(ctx context.Context, scope netrules.Scope) error
	Remove(ctx context.Context) error
	Status(ctx context.Context) (*netrules.Status, error)
	ListenersReady(v4, v6 bool) bool
}

// netlinkWatcher is the part of internal/events.Watcher the daemon uses. The
// watcher owns the socket, the 10s x 3 rebuild policy and its own state; the
// daemon mirrors that state into monitors.netlink and never polls.
type netlinkWatcher interface {
	Run()
	Events() <-chan events.Event
	Status() events.WatcherStatus
	NeedRebuild() bool
	MarkVerified()
	Suppress(until time.Time)
	Close() error
}

type req struct {
	req   Request
	reply chan *Response
}

// Operation kinds carried through opCh.
const (
	opUpdate = "update"
	opCmd    = "cmd"
)

// opResult is the result of an operation that ran off the event loop. The token
// identifies the operation: a result whose token was invalidated in the meantime
// is discarded instead of touching the state.
type opResult struct {
	kind  string
	opID  string
	verb  string
	token int64
	resp  *Response
	// update transaction payload
	data      []byte
	candidate *derivedCandidate
	info      *core.Info
	err       *ErrorInfo
	reply     chan *Response
}

// asyncOp books one in-flight operation.
type asyncOp struct {
	source    sourceTicket
	sourceOK  bool
	token     int64
	opID      string
	verb      string
	reply     chan *Response
	cancel    context.CancelFunc
	cancelled bool
}

type daemon struct {
	boot        bool
	view        atomic.Pointer[readSnapshot]
	activity    atomic.Uint64
	stopPending atomic.Int32
	readSlots   chan struct{}
	p           config.Paths
	st          store.State
	lock        *store.Lock
	log         *Logger
	sup         *core.Supervisor
	nr          dataPlane
	nl          netlinkWatcher
	fs          *events.FsWatcher
	sch         *events.Scheduler
	ln          net.Listener

	reqCh chan *req
	opCh  chan opResult
	sigCh chan os.Signal
	done  chan struct{}
	// doneOnce guards the loop-gone signal read by off-loop operations.
	doneOnce sync.Once

	coreExitCh <-chan core.Exit
	nlCh       <-chan events.Event
	fsCh       <-chan events.FsEvent

	// liveGen is the generation the daemon currently expects to be running;
	// 0 when no core is owned. It isolates exits of replaced processes.
	liveGen                              int64
	switching                            bool
	coreBegan, coreDue, netDue, watchDue time.Time
	watchAttempts                        int
	stateErr                             error
	blocked                              error
	lastSaved                            store.State

	// exited accounts every generation reported by an exit event exactly once.
	exited map[int64]bool

	// corePID/coreStart mirror the current core identity for the data plane's
	// listener ownership check. They are atomic because a status read may run
	// off the event loop while the loop updates the identity.
	corePID   atomic.Int64
	coreStart atomic.Uint64

	ops   map[int64]*asyncOp
	opSeq int64

	pending *pendingVerify

	// netlink reconciliation: the first event always triggers one verification,
	// even though no fingerprint baseline exists yet.
	fingerprint string
	fpKnown     bool

	// module disable intent, remembered until the module is enabled again
	moduleDisabled    bool
	preDisableRunning bool

	// exitAt is set by `sb stop` only: the daemon then exits deterministically
	// after the reply is delivered (even when auto update is enabled).
	exitAt time.Time
	// nextUpdateAt is the next daily-update deadline (zero = not scheduled).
	nextUpdateAt time.Time
	// updating guards the single-flight download of an update.
	updating bool
	exitCode int

	// Test seams.
	fetch      func(ctx context.Context, link string, limit int64) ([]byte, error)
	checkCore  func(path string, opts core.Options) (*core.Info, error)
	coreRun    core.Runner
	newNetlink func() (netlinkWatcher, error)
	killProc   func(pid int, sig syscall.Signal) error
}

func newDaemon(p config.Paths) *daemon {
	return &daemon{
		p: p, readSlots: make(chan struct{}, 4),
		st:     store.Default(),
		sch:    events.NewScheduler(),
		reqCh:  make(chan *req, 8),
		opCh:   make(chan opResult, 16),
		done:   make(chan struct{}),
		exited: map[int64]bool{},
		ops:    map[int64]*asyncOp{},
	}
}

// respond sends a reply when a caller is waiting. Background operations (the
// daily update) have no caller: nothing may be sent to a nil channel.
func respond(reply chan *Response, resp *Response) {
	if reply == nil {
		return
	}
	select {
	case reply <- resp:
	default:
	}
}

// runDaemon is the entry point of `sb daemon`.
func runDaemon(p config.Paths, boot bool) int {
	d := newDaemon(p)
	d.boot = boot
	if err := d.init(); err != nil {
		if errors.Is(err, errSkipBoot) {
			return 0
		}
		fmt.Fprintf(os.Stderr, "nakedsb daemon: %v\n", err)
		return 1
	}
	return d.loop()
}

func (d *daemon) init() error {
	if err := verifyPrivatePaths(d.p); err != nil {
		return err
	}
	if d.boot {
		if err := bootIntent(d.p); err != nil {
			return err
		}
	}
	if err := d.p.EnsureDirs(); err != nil {
		return err
	}
	if d.moduleFlagExists("disable") || d.moduleFlagExists("remove") {
		return errors.New("模块未启用")
	}
	lock, err := store.AcquireLock(d.p.Lock)
	if err != nil {
		return err
	}
	d.lock = lock
	if d.boot {
		if err := bootIntent(d.p); err != nil {
			d.releaseLock()
			return err
		}
	}
	d.log = NewLogger(d.p.LogsDir)
	// Only the resident manager changes its own membership. The CLI/WebUI and
	// isolated test roots never write a real cgroup file.
	if d.p.TestRoot == "" {
		if err := freezer.Prepare(); err != nil {
			d.log.Log("service", "error", "冻结组核验失败，未启动核心：%s", err)
			d.releaseLock()
			return err
		}
	}

	if err := d.loadState(); err != nil {
		d.releaseLock()
		return err
	}
	if secret, err := config.PanelSecret(d.p); err == nil {
		d.log.AddSecret(secret)
	} else {
		d.log.Log("service", "warn", "panel.key 不可用: %v", err)
	}

	d.nr = d.netManager()
	d.sup = core.NewSupervisor(core.SupOptions{
		CorePath:   d.p.Core,
		DataRoot:   d.p.DataRoot,
		ConfigPath: d.p.Effective,
		ProcRoot:   d.p.ProcDir,
		Log:        &logWriter{d: d, category: "core"},
	})
	d.coreExitCh = d.sup.Exits()

	// The control socket is created before any watcher starts, so a failure
	// here leaves nothing running behind.
	_ = os.Remove(d.p.Socket)
	ln, err := net.Listen("unix", d.p.Socket)
	if err != nil {
		d.releaseLock()
		return fmt.Errorf("监听 %s 失败: %w", d.p.Socket, err)
	}
	if err := os.Chmod(d.p.Socket, 0o600); err != nil {
		ln.Close()
		d.releaseLock()
		return err
	}
	d.ln = ln
	d.publish()
	d.activity.Add(1)
	defer func() { d.publish(); d.activity.Add(1) }()
	go d.serve()

	d.sigCh = make(chan os.Signal, 4)
	signal.Notify(d.sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	d.initWatchers()

	// The daily update exists only while the service runs with auto update on.
	if d.st.Desired.AutoUpdate && d.st.Desired.Running {
		d.armUpdate()
	}
	d.persist()
	d.log.Log("service", "info", "管理器启动 revision=%d desired.running=%t scope=%s", d.st.Revision, d.st.Desired.Running, d.st.Desired.Scope)

	// A leftover core from an unclean exit is reconciled first, then the
	// persisted intent is honoured.
	if err := d.reconcileOrphanCore(); err != nil {
		d.log.Log("service", "error", "无法接管遗留服务: %s", err)
		d.blocked = err
		return nil
	}
	if d.boot {
		d.resumeService()
	}
	return nil
}

// netManager builds the resident data plane for the current intent. Its options
// are read once at construction, so a changed mode or tether switch is applied
// by rebuilding it (see cmdTether) and reconciling the lease.
func (d *daemon) netManager() dataPlane {
	return netrules.New(netrules.Options{
		Hybrid:    d.st.Desired.Mode == "hybrid",
		Tether:    d.st.Desired.Tether,
		Exec:      netrules.NewRealExecutor(nil),
		LeasePath: d.p.Lease,
		ProcRoot:  d.p.ProcDir,
		CorePID:   func() int { return int(d.corePID.Load()) },
		// The recorded start time of the current core (mirrored from
		// state.Core.StartTicks) proves listener ownership across pid reuse.
		CoreStart: func() uint64 { return d.coreStart.Load() },
	})
}

// Preserve corrupt evidence rather than booting with a default identity.
func (d *daemon) loadState() error {
	st, err := store.Load(d.p.State)
	if err != nil {
		return err
	}
	d.st = st
	d.lastSaved = snapshotState(st)
	return nil
}

func (d *daemon) initWatchers() {
	nl, err := d.newNetlinkWatcher()
	if err != nil {
		d.st.Monitors.Netlink = events.StateFailed
		d.log.Log("net", "warn", "netlink 订阅失败: %v", err)
		d.watchAttempts = 0
		d.watchDue = time.Now().Add(events.RebuildDeadline)
	} else {
		d.attachNetlink(nl)
		go nl.Run()
	}
	if _, err := os.Stat(d.p.ModuleDir); err == nil {
		if fw, err := events.NewFSWatcher(d.p.ModuleDir); err != nil {
			d.st.Monitors.Inotify = "failed"
			d.log.Log("service", "warn", "inotify 订阅失败: %v", err)
		} else {
			d.fs = fw
			d.fsCh = fw.Events()
			d.st.Monitors.Inotify = "up"
			go fw.Run()
		}
	} else {
		d.st.Monitors.Inotify = "failed"
	}
	d.st.Monitors.Supervisor = true
}

func (d *daemon) newNetlinkWatcher() (netlinkWatcher, error) {
	if d.newNetlink != nil {
		return d.newNetlink()
	}
	return events.NewWatcher()
}

// attachNetlink installs a watcher and mirrors its real state immediately.
func (d *daemon) attachNetlink(nl netlinkWatcher) {
	d.watchDue = time.Time{}
	d.watchAttempts = 0
	d.nl = nl
	d.nlCh = nl.Events()
	state := nl.Status().State
	if state == "" {
		state = events.StateUp
	}
	d.st.Monitors.Netlink = state
}

// releaseLock drops the single-writer lock early (init failure only).
func (d *daemon) releaseLock() {
	if d.lock != nil {
		d.lock.Release()
		d.lock = nil
	}
}

// persist is the single state write of the daemon.
func (d *daemon) persist() error {
	if d.stateErr == nil && d.st.Revision > 0 && reflect.DeepEqual(d.lastSaved, d.st) {
		return nil
	}
	st, err := store.Save(d.p.State, d.st)
	if err != nil {
		d.log.Log("service", "error", "写入状态失败: %v", err)
		d.stateErr = err
		return err
	}
	d.st = st
	d.lastSaved = snapshotState(st)
	d.stateErr = nil
	d.publish()
	return nil
}

// errCause renders an error for the user without leaking secrets.
func (d *daemon) errCause(err error) string {
	var nrErr *netrules.Error
	if errors.As(err, &nrErr) {
		return nrErr.Error()
	}
	var ce *core.CheckError
	if errors.As(err, &ce) {
		return ce.Stage + ": " + ce.Cause
	}
	return err.Error()
}

// serve accepts control connections and serialises them through reqCh.
func (d *daemon) serve() {
	for {
		conn, err := d.ln.Accept()
		if err != nil {
			return
		}
		go d.handleConn(conn)
	}
}

func (d *daemon) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return
	}
	uid, err := peerUID(uc)
	if err != nil || uid != 0 {
		_ = writeLine(conn, &Response{OK: false, Error: &ErrorInfo{Stage: "ipc", Cause: "仅允许 uid 0 通过本地 socket 访问", Retryable: false, Hint: "使用 su/ksu 执行 sb"}})
		return
	}
	data, err := readLine(conn)
	if err != nil {
		return
	}
	var r Request
	if err := json.Unmarshal(data, &r); err != nil {
		_ = writeLine(conn, &Response{OK: false, Error: &ErrorInfo{Stage: "ipc", Cause: "请求无法解析", Retryable: false}})
		return
	}
	if res := d.readDirect(r); res != nil {
		_ = writeLine(conn, res)
		return
	}
	if r.Verb == "stop" {
		d.stopPending.Add(1)
		defer d.stopPending.Add(-1)
	}
	reply := make(chan *Response, 1)
	select {
	case d.reqCh <- &req{req: r, reply: reply}:
	case <-d.done:
		return
	case <-time.After(5 * time.Second):
		_ = writeLine(conn, &Response{OK: false, Error: &ErrorInfo{Stage: "ipc", Cause: "管理器繁忙", Retryable: true, Hint: "稍后重试"}})
		return
	}
	select {
	case resp := <-reply:
		_ = writeLine(conn, resp)
	case <-d.done:
		return
	}
}

// loop is the single event loop: every state change passes through here.
func (d *daemon) loop() int {
	exitAfterStop := false
	for {
		d.settle()
		d.sch.Set(d.nextDeadline())
		select {
		case r := <-d.reqCh:
			if r.req.Verb == "stop" || r.req.Verb == "start" || r.req.Verb == "restart" || !slowReadVerbs[r.req.Verb] {
				// Publish the final snapshot before the writer's reply is returned to the client.
				out := r.reply
				tmp := make(chan *Response, 1)
				if r.req.Verb != "update" {
					r.reply = tmp
				}
				d.changing(func() { exitAfterStop = d.dispatch(r) })
				if r.reply == tmp {
					select {
					case result := <-tmp:
						respond(out, result)
					default:
						respond(out, &Response{Error: &ErrorInfo{Stage: "ipc", Cause: "操作缺少结果"}})
					}
				}
			} else {
				exitAfterStop = d.dispatch(r)
			}
		case ex := <-d.coreExitCh:
			d.changing(func() { d.onCoreExit(ex) })
		case ev, ok := <-d.nlCh:
			if !ok {
				d.nlCh = nil
				d.st.Monitors.Netlink = events.StateFailed
				d.persist()
				continue
			}
			d.changing(func() { d.onNetlink(ev) })
		case ev, ok := <-d.fsCh:
			if !ok {
				d.fsCh = nil
				d.st.Monitors.Inotify = "failed"
				d.persist()
				continue
			}
			d.changing(func() { exitAfterStop = d.onFsEvent(ev) })
		case res := <-d.opCh:
			d.changing(func() { d.onOpDone(res) })
		case <-d.sch.C():
			d.changing(func() { d.onTimer() })
		case sig := <-d.sigCh:
			d.log.Log("service", "info", "收到信号 %v，准备退出", sig)
			d.changing(func() { exitAfterStop = d.moduleGoingAway(core.ReasonDaemonExit) })
		}
		if !d.exitAt.IsZero() && time.Now().After(d.exitAt) {
			exitAfterStop = true
		}
		if exitAfterStop {
			d.cleanup()
			return d.exitCode
		}
	}
}

// cleanup releases everything on the way out. The state document was persisted
// before the exit decision and is not rewritten here. The data plane is always
// withdrawn through netrules.Remove: it decides by itself (with a read-only
// residue check) whether anything is left, and a failure or a residue is
// reported and its evidence (the lease) kept instead of being swallowed.
func (d *daemon) cleanup() {
	d.invalidateOps("管理器正在退出")
	d.doneOnce.Do(func() {
		if d.done != nil {
			close(d.done)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	if err := d.nr.Remove(ctx); err != nil {
		d.exitCode = 1
		d.log.Log("net", "error", "退出时撤销接管失败，租约与残留已保留: %s", d.errCause(err))
		var ne *netrules.Error
		if errors.As(err, &ne) {
			for i, det := range ne.Detail {
				d.log.Log("net", "error", "残留.%d=%s", i, det)
			}
		}
	} else {
		d.log.Log("net", "info", "退出时网络已核验无残留")
	}
	cancel()
	if d.exitCode == 0 {
		d.shutdownCore(core.ReasonDaemonExit)
	}
	d.sup.Close()
	if d.nl != nil {
		_ = d.nl.Close()
	}
	if d.fs != nil {
		_ = d.fs.Close()
	}
	if d.ln != nil {
		_ = d.ln.Close()
	}
	_ = os.Remove(d.p.Socket)
	// Keep a stable inode for every writer, including offline commands.
	d.releaseLock()
	d.log.Log("service", "info", "管理器退出 code=%d", d.exitCode)
}

// nextDeadline returns the earliest pending deadline (zero disables the timer,
// so an idle service never wakes up on its own).
func (d *daemon) nextDeadline() time.Time {
	if d.blocked != nil || d.moduleDisabled {
		return time.Time{}
	}
	cands := []time.Time{d.watchDue}
	if d.st.Retry.Core.NextAt > 0 {
		cands = append(cands, retryAt(d.coreDue, d.st.Retry.Core.NextAt))
	}
	if d.st.Retry.Network.NextAt > 0 {
		cands = append(cands, retryAt(d.netDue, d.st.Retry.Network.NextAt))
	}
	if d.pending != nil {
		cands = append(cands, d.pending.deadline)
	}
	if !d.exitAt.IsZero() {
		cands = append(cands, d.exitAt)
	}
	if d.updatesAllowed() && d.st.Desired.AutoUpdate && d.st.Desired.Running && !d.nextUpdateAt.IsZero() {
		cands = append(cands, d.nextUpdateAt)
	}
	return events.Earliest(cands...)
}

// onTimer serves the single one-shot timer. Only due deadlines act.
func (d *daemon) onTimer() {
	now := time.Now()
	if d.blocked != nil || d.moduleDisabled {
		return
	}
	if !d.watchDue.IsZero() && !now.Before(d.watchDue) {
		d.watchDue = time.Time{}
		d.watchAttempts++
		if err := d.restartNetlink(); err != nil {
			if d.watchAttempts < events.MaxRebuildAttempts {
				d.watchDue = time.Now().Add(events.RebuildDeadline)
			}
		} else {
			d.onNetlink(events.Event{Overflow: true, State: events.StateUp, At: now})
		}
	}
	if d.pending != nil && !now.Before(d.pending.deadline) {
		d.finishPending()
	}
	if d.st.Retry.Core.NextAt > 0 && !now.Before(retryAt(d.coreDue, d.st.Retry.Core.NextAt)) {
		d.retryCoreStart()
	}
	if d.st.Retry.Network.NextAt > 0 && !now.Before(retryAt(d.netDue, d.st.Retry.Network.NextAt)) {
		d.retryNetworkApply()
	}
	if d.updatesAllowed() && d.st.Desired.AutoUpdate && d.st.Desired.Running && !d.nextUpdateAt.IsZero() && !now.Before(d.nextUpdateAt) {
		// The daily deadline is advanced here, in exactly one place, so a manual
		// update or a failing download cannot drift the anchor.
		d.advanceUpdate()
		d.log.Log("service", "info", "自动更新到期，开始单飞下载")
		d.startUpdate("auto", nil)
	}
}

// onOpDone routes the result of an operation that ran off the event loop.
func (d *daemon) onOpDone(res opResult) {
	if res.kind == opUpdate {
		d.onUpdateDone(res)
		return
	}
	d.onCmdDone(res)
}

// ensureMaps lazily initialises the loop-owned maps (the daemon is also built
// as a struct literal in tests).
func (d *daemon) ensureMaps() {
	if d.ops == nil {
		d.ops = map[int64]*asyncOp{}
	}
	if d.exited == nil {
		d.exited = map[int64]bool{}
	}
}

// nextToken hands out the operation token used to isolate late results.
func (d *daemon) nextToken() int64 {
	d.opSeq++
	return d.opSeq
}

// invalidateOps cancels every in-flight operation and answers its caller right
// away. Results that arrive later are discarded by their token, so a user stop,
// a second update or a network change can never be overwritten by an operation
// that started before it.
func (d *daemon) invalidateOps(reason string) {
	for _, op := range d.ops {
		if op.cancelled {
			continue
		}
		op.cancelled = true
		if op.cancel != nil {
			op.cancel()
		}
		if op.verb == "update" {
			d.updating = false
		}
		respond(op.reply, &Response{OK: false, OpID: op.opID, Error: &ErrorInfo{
			Stage:     "client",
			Cause:     "操作已取消：" + reason,
			Retryable: true,
			Hint:      "重新执行命令",
		}})
	}
}

// deliver hands an operation result to the loop, or answers the caller directly
// when the loop is already gone.
func (d *daemon) deliver(res opResult) {
	select {
	case d.opCh <- res:
	case <-d.done:
		respond(res.reply, &Response{OK: false, Error: &ErrorInfo{Stage: "client", Cause: "管理器正在退出", Retryable: true, Hint: "重新执行命令"}})
	}
}

// doFetch downloads the remote configuration (test seam).
func (d *daemon) doFetch(ctx context.Context, link string) ([]byte, error) {
	if d.fetch != nil {
		return d.fetch(ctx, link, config.MaxBytes)
	}
	return config.Download(ctx, link, config.MaxBytes)
}

// doCheckCore validates the core binary and configuration (test seam).
func (d *daemon) doCheckCore(path string, opts core.Options) (*core.Info, error) {
	if d.checkCore != nil {
		return d.checkCore(path, opts)
	}
	if opts.Run == nil {
		opts.Run = d.coreRun
	}
	return core.Check(path, opts)
}

// readEnv is the read-only environment a slow read command works from.
type readEnv struct {
	p         config.Paths
	nr        dataPlane
	log       *Logger
	coreRun   core.Runner
	checkCore func(path string, opts core.Options) (*core.Info, error)
}

func (d *daemon) readEnv() readEnv {
	env := readEnv{p: d.p, nr: d.nr, log: d.log, coreRun: d.coreRun, checkCore: d.checkCore}
	return env
}

// doCheckCore validates a core binary with the injected runner.
func (e readEnv) doCheckCore(path string, opts core.Options) (*core.Info, error) {
	if e.checkCore != nil {
		return e.checkCore(path, opts)
	}
	if opts.Run == nil {
		opts.Run = e.coreRun
	}
	return core.Check(path, opts)
}

// joinInts renders a uid list for CLI output.
func joinInts(v []int) string {
	parts := make([]string, 0, len(v))
	for _, n := range v {
		parts = append(parts, fmt.Sprint(n))
	}
	return strings.Join(parts, ",")
}
