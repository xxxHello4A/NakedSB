package core

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ExitReason explains why the core process ended. The daemon never guesses a
// reason from a PID; it records the intent before signalling and reads it back
// when cmd.Wait() returns.
type ExitReason string

const (
	ReasonUserStop      ExitReason = "user_stop"
	ReasonConfigReplace ExitReason = "config_replace"
	ReasonCoreReplace   ExitReason = "core_replace"
	ReasonModuleDisable ExitReason = "module_disable"
	ReasonModuleRemove  ExitReason = "module_remove"
	ReasonDaemonExit    ExitReason = "daemon_exit"
	ReasonCrash         ExitReason = "crash"
)

// Exit is delivered once per generation when cmd.Wait() returns.
type Exit struct {
	Lifetime   time.Duration `json:"-"`
	Reason     ExitReason    `json:"reason"`
	Code       int           `json:"code"`
	Err        string        `json:"err,omitempty"`
	PID        int           `json:"pid"`
	Generation int64         `json:"generation"`
	At         int64         `json:"at"`
	// Merged lists the exits folded into this event as "<generation>:<reason>"
	// when the consumer fell behind MaxPendingExits. A merged event still
	// accounts for every generation exactly once: 1+len(Merged) generations.
	Merged []string `json:"merged,omitempty"`
}

// Generations returns every generation this event accounts for.
func (e Exit) Generations() []int64 {
	out := make([]int64, 0, 1+len(e.Merged))
	out = append(out, e.Generation)
	for _, m := range e.Merged {
		if i := strings.IndexByte(m, ':'); i > 0 {
			if g, err := strconv.ParseInt(m[:i], 10, 64); err == nil {
				out = append(out, g)
			}
		}
	}
	return out
}

// Bounds of the exit hand-off. exitChannelCap is the small buffer between the
// wait goroutine and the consumer; the queue in front of it absorbs bursts and
// coalesces them, so an exit event is never silently dropped.
const (
	exitChannelCap  = 4
	MaxPendingExits = 16
)

// SupOptions configures a Supervisor.
type SupOptions struct {
	CorePath   string
	DataRoot   string
	ConfigPath string
	ProcRoot   string
	UID        int
	GID        int
	Log        io.Writer
	// Start injects the process starter (tests replace it).
	Start func(cmd *exec.Cmd) error
}

// Signature records the on-disk core binary identity at start time so a
// replaced binary is reported as core_replace instead of crash.
type Signature struct {
	Size    int64 `json:"size"`
	ModTime int64 `json:"mod_time"`
}

// Supervisor owns exactly one core process at a time.
type Supervisor struct {
	opts SupOptions

	mu        sync.Mutex
	cmd       *exec.Cmd
	pid       int
	gen       int64
	started   time.Time
	reason    ExitReason
	running   bool
	exited    chan Exit
	sig       Signature
	stopTimer *time.Timer

	// Exit queue. publish() never blocks and never drops: it appends to the
	// queue, coalescing older entries when the bound is reached, and a single
	// pump goroutine hands entries to the consumer channel.
	qmu       sync.Mutex
	queue     []Exit
	qsignal   chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

// NewSupervisor builds a supervisor without starting anything.
func NewSupervisor(opts SupOptions) *Supervisor {
	if opts.UID == 0 {
		opts.UID = 0
	}
	if opts.GID == 0 {
		opts.GID = 17999
	}
	s := &Supervisor{
		opts:    opts,
		exited:  make(chan Exit, exitChannelCap),
		qsignal: make(chan struct{}, 1),
		done:    make(chan struct{}),
	}
	go s.pump()
	return s
}

// Exits returns the channel that receives exactly one Exit per generation
// (coalesced events list their merged generations in Exit.Merged).
func (s *Supervisor) Exits() <-chan Exit { return s.exited }

// Close stops the delivery goroutine. Exits already queued are discarded; the
// daemon calls it on shutdown when nobody will read the channel anymore.
func (s *Supervisor) Close() {
	s.closeOnce.Do(func() { close(s.done) })
}

// PendingExits returns how many exit events are waiting for the consumer
// (queued plus not yet taken from the hand-off channel).
func (s *Supervisor) PendingExits() int {
	s.qmu.Lock()
	n := len(s.queue)
	s.qmu.Unlock()
	return n + len(s.exited)
}

// publish records one exit event. It is called from the cmd.Wait goroutine and
// must never block: a consumer that is busy tearing down or stopped must not be
// able to make an exit disappear.
func (s *Supervisor) publish(ev Exit) {
	s.qmu.Lock()
	// The same generation reported twice is merged, never duplicated.
	for i := range s.queue {
		if s.queue[i].Generation == ev.Generation && s.queue[i].PID == ev.PID {
			s.queue[i].Merged = append(s.queue[i].Merged, mergeTag(ev))
			s.qmu.Unlock()
			return
		}
	}
	s.queue = append(s.queue, ev)
	// Bounded queue: fold the two oldest entries into one. The folded event
	// keeps the oldest reason and lists every generation it now accounts for.
	for len(s.queue) > MaxPendingExits {
		older, newer := s.queue[0], s.queue[1]
		s.queue = s.queue[2:]
		folded := older
		folded.Merged = append(folded.Merged, mergeTag(newer))
		folded.Merged = append(folded.Merged, newer.Merged...)
		s.queue = append([]Exit{folded}, s.queue...)
	}
	s.qmu.Unlock()
	select {
	case s.qsignal <- struct{}{}:
	default:
	}
}

// mergeTag renders "<generation>:<reason>" for a folded exit.
func mergeTag(ev Exit) string {
	return strconv.FormatInt(ev.Generation, 10) + ":" + string(ev.Reason)
}

// pump hands queued exits to the consumer. It blocks on the channel instead of
// dropping, and gives up only when Close is called.
func (s *Supervisor) pump() {
	for {
		s.qmu.Lock()
		if len(s.queue) == 0 {
			s.qmu.Unlock()
			select {
			case <-s.qsignal:
			case <-s.done:
				return
			}
			continue
		}
		ev := s.queue[0]
		s.queue = s.queue[1:]
		s.qmu.Unlock()
		select {
		case s.exited <- ev:
		case <-s.done:
			return
		}
	}
}

// Running reports whether a core process is currently owned (no probing).
func (s *Supervisor) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// PID returns the current pid (0 when stopped).
func (s *Supervisor) PID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return 0
	}
	return s.pid
}

// Generation returns the current core generation.
func (s *Supervisor) Generation() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// CoreChanged reports whether the core binary changed on disk since start.
func (s *Supervisor) CoreChanged() bool {
	s.mu.Lock()
	sig := s.sig
	s.mu.Unlock()
	if sig.Size == 0 && sig.ModTime == 0 {
		return false
	}
	st, err := os.Stat(s.opts.CorePath)
	if err != nil {
		return true
	}
	return st.Size() != sig.Size || st.ModTime().Unix() != sig.ModTime
}

// Start launches one core generation. It returns once the process is created;
// the exit is reported asynchronously through Exits().
func (s *Supervisor) Start(generation int64) (int, error) {
	s.mu.Lock()
	if s.running {
		pid := s.pid
		s.mu.Unlock()
		return pid, errors.New("核心已在运行")
	}
	cmd := exec.Command(s.opts.CorePath, "run", "-D", s.opts.DataRoot, "-c", s.opts.ConfigPath)
	cmd.Stdout = s.opts.Log
	cmd.Stderr = s.opts.Log
	if cmd.Stdout == nil {
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
	}
	cmd.Env = []string{
		"PATH=/system/bin:/system/xbin:/vendor/bin",
		"HOME=" + s.opts.DataRoot,
		"TMPDIR=" + s.opts.DataRoot + "/run",
	}
	if os.Geteuid() == 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: 0, Gid: uint32(s.opts.GID), Groups: []uint32{uint32(s.opts.GID)}},
		}
	}
	start := s.opts.Start
	if start == nil {
		start = func(c *exec.Cmd) error { return c.Start() }
	}
	if err := start(cmd); err != nil {
		s.mu.Unlock()
		return 0, err
	}
	s.cmd = cmd
	s.pid = cmd.Process.Pid
	s.gen = generation
	s.started = time.Now()
	s.reason = ""
	s.running = true
	if st, err := os.Stat(s.opts.CorePath); err == nil {
		s.sig = Signature{Size: st.Size(), ModTime: st.ModTime().Unix()}
	} else {
		s.sig = Signature{}
	}
	s.mu.Unlock()

	go s.wait(cmd, generation)
	return cmd.Process.Pid, nil
}

// wait is the single cmd.Wait() of one generation.
func (s *Supervisor) wait(cmd *exec.Cmd, generation int64) {
	err := cmd.Wait()
	ended := time.Now()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	s.mu.Lock()
	reason := s.reason
	lifetime := ended.Sub(s.started)
	if reason == "" {
		reason = ReasonCrash
	}
	sigChanged := false
	if st, serr := os.Stat(s.opts.CorePath); serr == nil && s.sig.Size != 0 {
		sigChanged = st.Size() != s.sig.Size || st.ModTime().Unix() != s.sig.ModTime
	}
	s.running = false
	if s.cmd == cmd {
		s.cmd = nil
		s.pid = 0
	}
	if s.stopTimer != nil {
		s.stopTimer.Stop()
		s.stopTimer = nil
	}
	if reason == ReasonCrash && sigChanged {
		// The user replaced the binary while it was running.
		reason = ReasonCoreReplace
	}
	s.mu.Unlock()

	ev := Exit{Reason: reason, Code: code, PID: cmd.Process.Pid, Generation: generation, At: ended.Unix(), Lifetime: lifetime}
	if err != nil && reason == ReasonCrash {
		ev.Err = err.Error()
	}
	s.publish(ev)
}

// Stop signals the core with the given intent and waits for the exit event.
// It never polls: the wait comes from the cmd.Wait() goroutine.
func (s *Supervisor) Stop(reason ExitReason, timeout time.Duration) error {
	s.mu.Lock()
	if !s.running || s.cmd == nil {
		s.mu.Unlock()
		return nil
	}
	s.reason = reason
	cmd := s.cmd
	pid := s.pid
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if s.stopTimer == nil {
		s.stopTimer = time.AfterFunc(timeout, func() {
			s.mu.Lock()
			stillRunning := s.running
			c := s.cmd
			s.mu.Unlock()
			if stillRunning && c == cmd && c.Process != nil {
				_ = c.Process.Kill()
			}
		})
	}
	s.mu.Unlock()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		// Already gone: the wait goroutine will deliver the exit.
		_ = pid
	}
	return nil
}

// MarkReason records the exit intent without signalling (module disable/remove).
func (s *Supervisor) MarkReason(reason ExitReason) {
	s.mu.Lock()
	s.reason = reason
	s.mu.Unlock()
}

// CurrentReason returns the pending exit intent.
func (s *Supervisor) CurrentReason() ExitReason {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reason
}
