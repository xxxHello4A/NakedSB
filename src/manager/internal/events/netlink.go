package events

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// netlink message types and groups (linux/rtnetlink.h). Only link, address,
// route and rule groups are subscribed.
const (
	rtmNewLink  = 16
	rtmDelLink  = 17
	rtmNewAddr  = 20
	rtmDelAddr  = 21
	rtmNewRoute = 24
	rtmDelRoute = 25
	rtmNewRule  = 32
	rtmDelRule  = 33

	nlmsgNoop    = 1
	nlmsgError   = 2
	nlmsgDone    = 3
	nlmsgOverrun = 4

	rtmgrpLink      = 0x1
	rtmgrpIPv4IfAdr = 0x10
	rtmgrpIPv4Route = 0x40
	rtmgrpIPv4Rule  = 0x80
	rtmgrpIPv6IfAdr = 0x100
	rtmgrpIPv6Route = 0x400
	rtmgrpIPv6Rule  = 0x40000

	// Route groups subscribed by the manager.
	netlinkGroups = rtmgrpLink | rtmgrpIPv4IfAdr | rtmgrpIPv4Route |
		rtmgrpIPv4Rule | rtmgrpIPv6IfAdr | rtmgrpIPv6Route | rtmgrpIPv6Rule

	iffUp      = 0x1
	iffRunning = 0x40
	iffLowerUp = 0x10000
	iffDormant = 0x20000

	rtTableUnspec  = 0
	rtTableCompat  = 252
	rtTableDefault = 253
	rtTableMain    = 254

	rtattrTable    = 15
	rtattrPriority = 6
	rtattrFwmark   = 10
	rtattrFwmask   = 12

	sizeOfNlMsghdr = 16
	enoBufs        = 105
)

// Event kinds reported to the daemon.
const (
	KindLink  = "link"
	KindAddr4 = "addr4"
	KindAddr6 = "addr6"
	KindRoute = "route"
	KindRule  = "rule"
	KindSelf  = "self"
	KindOther = "other"
)

// Filter describes which own resources must be suppressed while the manager is
// writing its own rules, so that self-echo does not restart the event loop.
type Filter struct {
	Tables map[uint32]bool
	PreMin uint32
	PreMax uint32
	Marks  []uint32
}

// OwnedResources returns the filter for the NSB data plane resources.
func OwnedResources() Filter {
	return Filter{
		Tables: map[uint32]bool{7100: true, 7101: true, 7102: true, 7103: true, 7104: true,
			7105: true, 7106: true, 7107: true, 7108: true, 7109: true},
		PreMin: 6800,
		PreMax: 6899,
		Marks:  []uint32{0x10000000, 0x20000000, 0x40000000},
	}
}

func (f Filter) ownTable(t uint32) bool {
	if f.Tables != nil && f.Tables[t] {
		return true
	}
	return false
}

func (f Filter) ownPref(p uint32) bool {
	return f.PreMax >= f.PreMin && p >= f.PreMin && p <= f.PreMax
}

func (f Filter) ownMark(mark, mask uint32) bool {
	for _, m := range f.Marks {
		if mask == 0 {
			mask = 0xffffffff
		}
		if mark&mask == m && mask&m != 0 {
			return true
		}
	}
	return false
}

// Parsed holds the classification of one netlink message.
type Parsed struct {
	Kind     string
	Relevant bool
	Overflow bool
}

// parseAttributes walks rtattrs starting at off.
func parseAttributes(msg []byte, off int, fn func(typ uint16, val []byte)) {
	for off+4 <= len(msg) {
		l := int(binary.LittleEndian.Uint16(msg[off : off+2]))
		t := binary.LittleEndian.Uint16(msg[off+2 : off+4])
		if l < 4 || off+l > len(msg) {
			return
		}
		fn(t, msg[off+4:off+l])
		off += (l + 3) &^ 3
	}
}

// classify decides whether one nlmsghdr payload is relevant to the manager.
func classify(msgType uint16, body []byte, f Filter) Parsed {
	switch msgType {
	case rtmNewLink, rtmDelLink:
		if len(body) < 16 {
			return Parsed{Kind: KindOther}
		}
		change := binary.LittleEndian.Uint32(body[12:16])
		flags := binary.LittleEndian.Uint32(body[8:12])
		mask := change & (iffUp | iffRunning | iffLowerUp | iffDormant)
		if mask == 0 && flags&(iffUp|iffRunning) == 0 {
			return Parsed{Kind: KindOther}
		}
		return Parsed{Kind: KindLink, Relevant: true}
	case rtmNewAddr, rtmDelAddr:
		if len(body) < 8 {
			return Parsed{Kind: KindOther}
		}
		family := body[0]
		index := binary.LittleEndian.Uint32(body[4:8])
		if index == 0 {
			return Parsed{Kind: KindOther}
		}
		switch family {
		case syscall.AF_INET:
			return Parsed{Kind: KindAddr4, Relevant: true}
		case syscall.AF_INET6:
			return Parsed{Kind: KindAddr6, Relevant: true}
		}
		return Parsed{Kind: KindOther}
	case rtmNewRoute, rtmDelRoute:
		if len(body) < 12 {
			return Parsed{Kind: KindOther}
		}
		family := body[0]
		if family != syscall.AF_INET && family != syscall.AF_INET6 {
			return Parsed{Kind: KindOther}
		}
		table := uint32(body[4])
		parseAttributes(body, 12, func(t uint16, v []byte) {
			if t == rtattrTable && len(v) >= 4 {
				table = binary.LittleEndian.Uint32(v[:4])
			}
		})
		if f.ownTable(table) {
			return Parsed{Kind: KindSelf}
		}
		return Parsed{Kind: KindRoute, Relevant: true}
	case rtmNewRule, rtmDelRule:
		if len(body) < 12 {
			return Parsed{Kind: KindOther}
		}
		family := body[0]
		if family != syscall.AF_INET && family != syscall.AF_INET6 {
			return Parsed{Kind: KindOther}
		}
		table := uint32(body[4])
		var pref, mark, mask uint32
		parseAttributes(body, 12, func(t uint16, v []byte) {
			if len(v) < 4 {
				return
			}
			switch t {
			case rtattrTable:
				table = binary.LittleEndian.Uint32(v[:4])
			case rtattrPriority:
				pref = binary.LittleEndian.Uint32(v[:4])
			case rtattrFwmark:
				mark = binary.LittleEndian.Uint32(v[:4])
			case rtattrFwmask:
				mask = binary.LittleEndian.Uint32(v[:4])
			}
		})
		if f.ownTable(table) || f.ownPref(pref) || (mark != 0 && f.ownMark(mark, mask)) {
			if table == rtTableCompat {
				return Parsed{Kind: KindRule, Relevant: true}
			}
			return Parsed{Kind: KindSelf}
		}
		return Parsed{Kind: KindRule, Relevant: true}
	}
	return Parsed{Kind: KindOther}
}

// ParseBuffer splits a netlink receive buffer into messages and classifies
// them. It is pure and unit tested without a socket.
func ParseBuffer(buf []byte, f Filter) (out []Parsed, truncated bool) {
	off := 0
	for off+sizeOfNlMsghdr <= len(buf) {
		l := int(binary.LittleEndian.Uint32(buf[off : off+4]))
		if l < sizeOfNlMsghdr || off+l > len(buf) {
			break
		}
		msgType := binary.LittleEndian.Uint16(buf[off+4 : off+6])
		flags := binary.LittleEndian.Uint16(buf[off+6 : off+8])
		body := buf[off+sizeOfNlMsghdr : off+l]
		off += (l + 3) &^ 3
		if flags&0x2 != 0 { // NLM_F_MULTI, keep walking
			_ = flags
		}
		switch msgType {
		case nlmsgNoop, nlmsgDone:
		case nlmsgOverrun:
			out = append(out, Parsed{Overflow: true, Relevant: true, Kind: KindOther})
		case nlmsgError:
			if len(body) >= 4 {
				code := int32(binary.LittleEndian.Uint32(body[:4]))
				if code == 0 {
					// ACK: not a change notification.
					continue
				}
				if -code == enoBufs || code == -enoBufs {
					out = append(out, Parsed{Overflow: true, Relevant: true, Kind: KindOther})
				}
			}
		default:
			out = append(out, classify(msgType, body, f))
		}
	}
	if off < len(buf) {
		truncated = true
	}
	return out, truncated
}

// Netlink subscription states, matching state.json monitors.netlink.
const (
	StateUp      = "up"
	StateLimited = "limited"
	StateFailed  = "failed"
)

// Rebuild policy for a lost subscription: one fixed deadline per attempt and at
// most three attempts. After that the watcher reports failed and stops; there
// is no polling fallback and no periodic watchdog.
const (
	RebuildDeadline    = 10 * time.Second
	MaxRebuildAttempts = 3
)

// WatcherStatus is the rebuild-relevant state of the netlink subscription. It
// is the single source of truth the daemon mirrors into state.json: State for
// monitors.netlink, Rebuild for the "a rebuild is required" signal, Verify for
// "a full re-verification is required" (ENOBUFS/OVERRUN/lost subscription).
type WatcherStatus struct {
	State     string `json:"state"` // up | limited | failed
	Err       string `json:"err,omitempty"`
	Attempts  int    `json:"attempts"`
	Rebuild   bool   `json:"rebuild"`
	Verify    bool   `json:"verify"`
	Overflows int    `json:"overflows"`
	At        int64  `json:"at,omitempty"`
}

// Watcher subscribes to NETLINK_ROUTE and emits coalesced events.
type Watcher struct {
	file     *os.File
	out      chan Event
	filter   Filter
	debounce time.Duration
	maxDelay time.Duration

	suppressUntil atomic.Int64 // unix nanos; own-resource messages are dropped
	closeOnce     sync.Once
	done          chan struct{}
	closed        atomic.Bool

	// The socket is only touched through readFn/reopenFn, so a read failure and
	// its rebuild can be driven deterministically in tests.
	readFn       func(*os.File, []byte) (int, error)
	reopenFn     func() (*os.File, error)
	rebuildDelay time.Duration
	maxRebuild   int

	mu     sync.Mutex
	status WatcherStatus
}

// openNetlink creates and binds the NETLINK_ROUTE socket.
func openNetlink() (*os.File, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: netlinkGroups}
	if err := syscall.Bind(fd, sa); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("netlink bind: %w", err)
	}
	// A generous receive buffer keeps bursts from being dropped.
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	f := os.NewFile(uintptr(fd), "netlink-route")
	if f == nil {
		syscall.Close(fd)
		return nil, errors.New("netlink socket wrap failed")
	}
	return f, nil
}

// NewWatcher opens the netlink socket. The caller must Close it.
func NewWatcher() (*Watcher, error) {
	f, err := openNetlink()
	if err != nil {
		return nil, err
	}
	w := &Watcher{
		file:         f,
		out:          make(chan Event, 4),
		filter:       OwnedResources(),
		debounce:     DefaultDebounce,
		maxDelay:     DefaultMaxDelay,
		done:         make(chan struct{}),
		readFn:       func(f *os.File, buf []byte) (int, error) { return f.Read(buf) },
		reopenFn:     openNetlink,
		rebuildDelay: RebuildDeadline,
		maxRebuild:   MaxRebuildAttempts,
	}
	w.status = WatcherStatus{State: StateUp, At: time.Now().Unix()}
	return w, nil
}

// SetFilter replaces the own-resource filter.
func (w *Watcher) SetFilter(f Filter) {
	w.mu.Lock()
	w.filter = f
	w.mu.Unlock()
}

// SetTiming overrides debounce and storm cap (tests).
func (w *Watcher) SetTiming(debounce, maxDelay time.Duration) {
	w.mu.Lock()
	w.debounce, w.maxDelay = debounce, maxDelay
	w.mu.Unlock()
}

// Suppress drops own-resource messages until the given instant. The daemon
// calls it around its own writes so self-echo cannot restart the loop.
func (w *Watcher) Suppress(until time.Time) { w.suppressUntil.Store(until.UnixNano()) }

// Events returns the coalesced event channel.
func (w *Watcher) Events() <-chan Event { return w.out }

// Status reports the health of the subscription: state, last error, rebuild
// attempts, and whether a rebuild or a full verification is still required.
func (w *Watcher) Status() WatcherStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status
}

// NeedRebuild reports whether the reader stopped and the subscription has to be
// rebuilt before any further event can arrive.
func (w *Watcher) NeedRebuild() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status.Rebuild
}

// MarkVerified clears the "verification required" flag after the daemon has
// re-read the network state; a limited watcher returns to up.
func (w *Watcher) MarkVerified() {
	w.mu.Lock()
	w.status.Verify = false
	if w.status.State == StateLimited {
		w.status.State = StateUp
	}
	w.status.At = time.Now().Unix()
	w.mu.Unlock()
}

// Close releases the socket and stops the reader.
func (w *Watcher) Close() error {
	w.closeOnce.Do(func() {
		w.closed.Store(true)
		close(w.done)
		w.mu.Lock()
		f := w.file
		w.file = nil
		w.mu.Unlock()
		if f != nil {
			_ = f.Close()
		}
	})
	return nil
}

func (w *Watcher) isClosed() bool { return w.closed.Load() }

func (w *Watcher) currentFile() *os.File {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.file
}

// sleep waits for d, returning false when the watcher is closed first.
func (w *Watcher) sleep(d time.Duration) bool {
	if d <= 0 {
		select {
		case <-w.done:
			return false
		default:
			return true
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-w.done:
		return false
	}
}

// signal hands an event to the consumer without ever blocking the reader. When
// the consumer is behind, the pending event is upgraded to a full-verification
// request instead of being dropped.
func (w *Watcher) signal(ev Event) {
	select {
	case w.out <- ev:
	default:
		select {
		case old := <-w.out:
			old.Overflow = true
			old.Kinds = nil // overflow requires a complete verification, not an unbounded list
			if ev.State != "" {
				old.State = ev.State
			}
			if ev.Err != "" {
				old.Err = ev.Err
			}
			old.At = ev.At
			select {
			case w.out <- old:
			default:
			}
		default:
			// The channel was drained concurrently: try once more, and if the
			// consumer is still faster than us the event is already superseded
			// by a verification request carried by the next one.
			ev.Overflow = true
			select {
			case w.out <- ev:
			default:
			}
		}
	}
}

// noteOverflow records an ENOBUFS/OVERRUN (or truncated buffer): the watcher is
// still usable but may have missed messages, so the daemon must re-read the
// whole network state once.
func (w *Watcher) noteOverflow() {
	w.mu.Lock()
	w.status.Overflows++
	w.status.Verify = true
	if w.status.State == StateUp {
		w.status.State = StateLimited
	}
	w.status.At = time.Now().Unix()
	w.mu.Unlock()
}

// markReadFailure records a dead subscription: the reader is gone, so the
// watcher is failed until a rebuild succeeds and a full verification is due.
func (w *Watcher) markReadFailure(err error) {
	w.mu.Lock()
	w.status.State = StateFailed
	w.status.Err = err.Error()
	w.status.Rebuild = true
	w.status.Verify = true
	w.status.At = time.Now().Unix()
	w.mu.Unlock()
}

// Run reads messages until the socket is closed or the subscription fails. A
// read failure is never silent: the state becomes failed, one full
// verification is requested, and the socket is reopened with the fixed rebuild
// policy (RebuildDeadline, MaxRebuildAttempts). After a successful rebuild a
// verification is requested immediately. If every attempt fails the state stays
// failed and the loop stops - it never falls back to polling.
func (w *Watcher) Run() {
	for {
		err := w.loop()
		if w.isClosed() {
			return
		}
		if err == nil {
			err = errors.New("netlink 读取通道已关闭")
		}
		w.markReadFailure(err)
		w.signal(Event{Overflow: true, At: time.Now(), State: StateFailed, Err: err.Error()})
		if !w.rebuild() {
			return
		}
		// Rebuilt: verify immediately, the missed messages are unknown.
		w.signal(Event{Overflow: true, At: time.Now(), State: StateUp})
	}
}

// rebuild waits the fixed deadline and reopens the socket at most maxRebuild
// times. It reports whether a healthy subscription was restored; when it is
// not, the watcher is left in the failed state with no further retries.
func (w *Watcher) rebuild() bool {
	attempts := 0
	for {
		attempts++
		if !w.sleep(w.rebuildDelay) {
			return false
		}
		f, err := w.reopenFn()
		if err != nil {
			w.mu.Lock()
			w.status.State = StateFailed
			w.status.Err = err.Error()
			w.status.Attempts = attempts
			w.status.Verify = true
			w.status.Rebuild = attempts < w.maxRebuild
			w.status.At = time.Now().Unix()
			giveUp := attempts >= w.maxRebuild
			w.mu.Unlock()
			if giveUp {
				// No polling fallback: report failed and stop.
				w.signal(Event{Overflow: true, At: time.Now(), State: StateFailed, Err: err.Error()})
				return false
			}
			continue
		}
		w.mu.Lock()
		if w.isClosed() {
			w.mu.Unlock()
			if f != nil {
				_ = f.Close()
			}
			return false
		}
		old := w.file
		w.file = f
		overflows := w.status.Overflows
		w.status = WatcherStatus{
			State:     StateUp,
			Attempts:  attempts,
			Verify:    true,
			Overflows: overflows,
			At:        time.Now().Unix(),
		}
		w.mu.Unlock()
		if old != nil {
			_ = old.Close()
		}
		return true
	}
}

// loop reads and coalesces messages until the socket fails or Close is called.
// The error is returned to Run, which owns the rebuild policy.
func (w *Watcher) loop() error {
	w.mu.Lock()
	debounce, maxDelay, filter := w.debounce, w.maxDelay, w.filter
	w.mu.Unlock()
	c := &Coalescer{Debounce: debounce, MaxDelay: maxDelay, kinds: map[string]bool{}}
	type readResult struct {
		buf []byte
		n   int
		err error
	}
	readCh := make(chan readResult, 2)
	free := make(chan []byte, 4)
	file := w.currentFile()
	go func() {
		for {
			var buf []byte
			select {
			case buf = <-free:
			default:
				buf = make([]byte, 32*1024)
			}
			n, err := w.readFn(file, buf)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if errors.Is(err, syscall.ENOBUFS) {
				w.noteOverflow()
				w.signal(Event{Overflow: true, State: StateLimited, At: time.Now()})
				continue
			}
			select {
			case readCh <- readResult{buf: buf, n: n, err: err}:
			case <-w.done:
				return
			}
			if err != nil || n == 0 {
				return
			}
		}
	}()

	var timer *time.Timer
	var timerC <-chan time.Time
	arm := func() {
		dl, ok := c.Deadline()
		if !ok {
			if timer != nil {
				timer.Stop()
			}
			timerC = nil
			return
		}
		if timer == nil {
			timer = time.NewTimer(time.Until(dl))
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(time.Until(dl))
		}
		timerC = timer.C
	}
	emit := func() {
		ev := c.Drain()
		if ev.Overflow || len(ev.Kinds) > 0 {
			if ev.Overflow {
				w.noteOverflow()
			}
			st := w.Status()
			ev.State = st.State
			w.signal(ev)
		}
		arm()
	}
	for {
		select {
		case <-w.done:
			if timer != nil {
				timer.Stop()
			}
			return nil
		case <-timerC:
			emit()
		case res := <-readCh:
			if res.err != nil {
				if w.isClosed() || errors.Is(res.err, os.ErrClosed) || errors.Is(res.err, io.EOF) {
					return nil
				}
				if errors.Is(res.err, syscall.EINTR) {
					continue
				}
				return res.err
			}
			if res.n <= 0 {
				return io.ErrUnexpectedEOF
			}
			msgs, truncated := ParseBuffer(res.buf[:res.n], filter)
			if res.n == len(res.buf) {
				truncated = true
			}
			select {
			case free <- res.buf:
			default:
			}
			now := time.Now()
			suppress := w.suppressUntil.Load()
			if suppress != 0 && now.UnixNano() > suppress {
				w.suppressUntil.Store(0)
				suppress = 0
			}
			fired := false
			for _, m := range msgs {
				if m.Kind == KindSelf {
					if suppress != 0 {
						continue
					}
					// Drift in our own resources (external deletion) matters.
					m.Kind = KindRule
					m.Relevant = true
				}
				if !m.Relevant {
					continue
				}
				if c.Add(m.Kind, now, m.Overflow) {
					fired = true
				}
			}
			if truncated {
				c.Add("", now, true)
			}
			if fired {
				emit()
			} else {
				arm()
			}
		}
	}
}

// StateString maps the watcher state to the state.json monitors value.
func StateString(err error, limited bool) string {
	if err != nil {
		return "failed"
	}
	if limited {
		return "limited"
	}
	return "up"
}
