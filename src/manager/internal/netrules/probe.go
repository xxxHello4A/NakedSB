package netrules

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"nakedsb.local/manager/internal/stack"
)

// Error kinds reported to the daemon and the UI.
const (
	KindUnknown     = "unknown"
	KindConflict    = "conflict"
	KindOrphan      = "orphan"
	KindUnsupported = "unsupported"
	KindIO          = "io"
	KindVerify      = "verify"
	KindNoListener  = "listener"
)

// Error is the structured netrules failure. Stage/Cause/Retryable/Hint match the
// CLI error contract; Detail carries the individual reasons.
type Error struct {
	Stage     string   `json:"stage"`
	Kind      string   `json:"kind"`
	Cause     string   `json:"cause"`
	Retryable bool     `json:"retryable"`
	Hint      string   `json:"hint"`
	Detail    []string `json:"detail,omitempty"`
}

func (e *Error) Error() string {
	if len(e.Detail) == 0 {
		return LogPrefix + " " + e.Stage + ": " + e.Cause
	}
	return LogPrefix + " " + e.Stage + ": " + e.Cause + " [" + strings.Join(e.Detail, "; ") + "]"
}

func newErr(stage, kind, cause string, retryable bool, hint string, detail ...string) *Error {
	return &Error{Stage: stage, Kind: kind, Cause: cause, Retryable: retryable, Hint: hint, Detail: detail}
}

// Options configures a Manager.
type Options struct {
	Exec      Executor
	LeasePath string
	ProcRoot  string
	// BinDirs overrides the tool search path (tests / prefixed roots).
	BinDirs []string
	// CorePID returns the current core pid for listener ownership checks.
	CorePID func() int
	// CoreStart returns the recorded start time (field 22 of /proc/<pid>/stat)
	// of the current core process. Together with CorePID it lets a listener be
	// attributed to this exact process instead of a recycled pid; when it is
	// nil the value recorded in the lease at commit time is used instead.
	CoreStart func() uint64
	// Hybrid selects the mixed data plane for every commit this manager makes:
	// IPv4 TCP is redirected to 127.0.0.1:7892 by one nat OUTPUT rule, IPv4 UDP
	// and IPv6 (TCP and UDP) stay on TPROXY 7893. The classic TPROXY layout is
	// untouched when it is false. The mode actually in force is always the one
	// recorded on the lease: a lease of the other mode is rebuilt (never
	// patched) by Apply, and is verified and torn down according to its own
	// record.
	Hybrid bool
	// Tether enables the hotspot / USB share takeover for every commit this
	// manager makes: traffic entering through a detected shared interface is
	// proxied by a dedicated chain. The interfaces are discovered by Probe
	// (`ip -o link show`); with none detected nothing is created, which is a
	// valid state. As with Hybrid, the mode in force is read back from the
	// lease: a lease records whether tether was part of the instance and for
	// which interfaces, and every verification and teardown path is driven by
	// that record.
	Tether bool
}

// WriteLogCap is the fixed capacity of the write-command journal. It is a
// diagnostic ring: the oldest entries are dropped, memory never grows with the
// uptime of the daemon.
const WriteLogCap = 64

// Manager implements Probe/Apply/Remove/Status over an Executor.
type Manager struct {
	ex        Executor
	leasePath string
	procRoot  string
	corePID   func() int
	coreStart func() uint64
	// hybrid is the configured data plane mode (Options.Hybrid). It decides
	// what a new commit installs; an existing lease is always handled by its
	// own recorded mode.
	hybrid bool
	// tether is the configured hotspot / USB share takeover (Options.Tether).
	// Like hybrid it only decides what a new commit installs: an existing lease
	// is verified and torn down by its own record.
	tether bool

	mu     sync.Mutex
	paths  map[string]string
	reads  int64
	writes int64
	wlog   []string
	// epoch advances on every write command, so a read cached inside one
	// verification pass is invalidated as soon as anything is changed.
	epoch int64
}

// New builds a Manager.
func New(opts Options) *Manager {
	m := &Manager{
		ex:        opts.Exec,
		leasePath: opts.LeasePath,
		procRoot:  opts.ProcRoot,
		corePID:   opts.CorePID,
		coreStart: opts.CoreStart,
		hybrid:    opts.Hybrid,
		tether:    opts.Tether,
		paths:     map[string]string{},
	}
	if m.ex == nil {
		m.ex = NewRealExecutor(opts.BinDirs)
	}
	if m.procRoot == "" {
		m.procRoot = "/proc"
	}
	return m
}

// Writes returns how many write commands were issued (regression tests assert
// that a failed preflight issues zero writes).
func (m *Manager) Writes() int64 { return atomic.LoadInt64(&m.writes) }

// Reads returns how many read commands were issued.
func (m *Manager) Reads() int64 { return atomic.LoadInt64(&m.reads) }

// WriteLog returns the write commands issued so far.
func (m *Manager) WriteLog() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.wlog))
	copy(out, m.wlog)
	return out
}

// ResetCounters clears the command counters (tests).
func (m *Manager) ResetCounters() {
	atomic.StoreInt64(&m.writes, 0)
	atomic.StoreInt64(&m.reads, 0)
	m.mu.Lock()
	m.wlog = nil
	m.epoch++
	m.mu.Unlock()
}

// Lookup resolves a tool once and caches the absolute path.
func (m *Manager) Lookup(name string) (string, error) {
	m.mu.Lock()
	if p, ok := m.paths[name]; ok {
		m.mu.Unlock()
		if p == "" {
			return "", fmt.Errorf("找不到 %s", name)
		}
		return p, nil
	}
	m.mu.Unlock()
	p, err := m.ex.LookPath(name)
	m.mu.Lock()
	if err != nil {
		m.paths[name] = ""
	} else {
		m.paths[name] = p
	}
	m.mu.Unlock()
	return p, err
}

// isWrite classifies a command line: every mutation must be counted.
func isWrite(name string, args []string) bool {
	switch name {
	case "iptables", "ip6tables":
		for _, a := range args {
			switch a {
			case "-N", "-A", "-I", "-D", "-F", "-X", "-P", "-Z", "-R":
				return true
			}
		}
		return false
	case "ip":
		for _, a := range args {
			switch a {
			case "add", "del", "delete", "replace", "change", "flush", "append", "prepend":
				return true
			}
		}
		return false
	}
	return false
}

// run executes one command, counting reads and writes. The argv is shaped here
// and nowhere else: every iptables/ip6tables call gets the -w lock wait, ip is
// left untouched.
func (m *Manager) run(ctx context.Context, name string, args ...string) (Result, error) {
	args = XtablesArgs(name, args)
	path, err := m.Lookup(name)
	if err != nil {
		return Result{Code: 127}, err
	}
	if isWrite(name, args) {
		atomic.AddInt64(&m.writes, 1)
		m.mu.Lock()
		m.epoch++
		line := name + " " + strings.Join(args, " ")
		if len(m.wlog) < WriteLogCap {
			m.wlog = append(m.wlog, line)
		} else {
			copy(m.wlog, m.wlog[1:])
			m.wlog[len(m.wlog)-1] = line
		}
		m.mu.Unlock()
	} else {
		atomic.AddInt64(&m.reads, 1)
	}
	return m.ex.Run(ctx, path, args...)
}

// write executes a write command and fails loudly on a non-zero exit. A lock
// timeout (exit code 4) is refused as such: the caller rolls back and reports a
// retryable unknown instead of continuing without the lock.
func (m *Manager) write(ctx context.Context, name string, args ...string) error {
	res, err := m.run(ctx, name, args...)
	cmd := name + " " + strings.Join(XtablesArgs(name, args), " ")
	if err != nil {
		return fmt.Errorf("%s: %v", cmd, err)
	}
	if isLockTimeout(name, res) {
		return &lockTimeoutError{cmd: cmd}
	}
	if res.Code != 0 {
		return fmt.Errorf("%s 退出码 %d: %s", cmd, res.Code, strings.TrimSpace(res.Out))
	}
	return nil
}

// readFile reads a file below the configured proc root.
func (m *Manager) readFile(rel string) (string, error) {
	data, err := readWholeFile(m.procRoot + "/" + rel)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// readSet caches the read-only facts of one verification pass. Probe, Status
// and Apply each open one read set and reuse it: the same mangle snapshot, the
// same RPDB rules, the same routing table and the same listener verdict are
// never read twice inside one check, and two different snapshots of the same
// table can never be mixed. Every write command bumps Manager.epoch, which
// invalidates the cached reads immediately, so a value read after a write is
// always fresh.
type readSet struct {
	m       *Manager
	mu      sync.Mutex
	mangle  map[int]cachedRead[*Mangle]
	natsnap *cachedRead[*Mangle]
	iprules map[int]cachedRead[[]IPRule]
	routes  map[string]cachedRead[string]
	// links caches the interface names of `ip -o link show`: the tether
	// detection reads it at most once per epoch, and only when tether takeover
	// is configured, so no read is spent on it otherwise.
	links *cachedRead[[]string]
	// listen is keyed by family and mode, because the sockets a family must own
	// depend on the mode (hybrid IPv4 listens its TCP on the redirect port).
	listen map[string]cachedRead[listenerReport]
	v6     *cachedRead[bool]
}

type cachedRead[T any] struct {
	epoch int64
	val   T
	err   error
}

func (m *Manager) newReadSet() *readSet {
	return &readSet{
		m:       m,
		mangle:  map[int]cachedRead[*Mangle]{},
		iprules: map[int]cachedRead[[]IPRule]{},
		routes:  map[string]cachedRead[string]{},
		listen:  map[string]cachedRead[listenerReport]{},
	}
}

func (m *Manager) epochNow() int64 {
	m.mu.Lock()
	e := m.epoch
	m.mu.Unlock()
	return e
}

// ipv6 reports whether the kernel provides IPv6, using stack.IPv6 over the
// configured proc root. The answer is a property of the running kernel, so it
// is memoised for the lifetime of the read set: one verification pass asks the
// proc tree once, and no extra subprocess is ever spawned for it. An error
// (permission, I/O) is never rounded to yes or no.
func (rs *readSet) ipv6() (bool, error) {
	rs.mu.Lock()
	if rs.v6 != nil {
		c := *rs.v6
		rs.mu.Unlock()
		return c.val, c.err
	}
	rs.mu.Unlock()
	val, err := stack.IPv6(rs.m.procRoot)
	rs.mu.Lock()
	rs.v6 = &cachedRead[bool]{epoch: rs.m.epochNow(), val: val, err: err}
	rs.mu.Unlock()
	return val, err
}

// snapshot returns the mangle table of one family, reading it at most once per
// epoch.
func (rs *readSet) snapshot(ctx context.Context, ver int) (*Mangle, error) {
	epoch := rs.m.epochNow()
	rs.mu.Lock()
	if c, ok := rs.mangle[ver]; ok && c.epoch == epoch {
		rs.mu.Unlock()
		return c.val, c.err
	}
	rs.mu.Unlock()
	val, err := rs.m.readMangle(ctx, ver)
	rs.mu.Lock()
	rs.mangle[ver] = cachedRead[*Mangle]{epoch: epoch, val: val, err: err}
	rs.mu.Unlock()
	return val, err
}

// ipRules returns the RPDB entries of one family, reading them at most once per
// epoch.
func (rs *readSet) ipRules(ctx context.Context, ver int) ([]IPRule, error) {
	epoch := rs.m.epochNow()
	rs.mu.Lock()
	if c, ok := rs.iprules[ver]; ok && c.epoch == epoch {
		rs.mu.Unlock()
		return c.val, c.err
	}
	rs.mu.Unlock()
	val, err := rs.m.readIPRules(ctx, ver)
	rs.mu.Lock()
	rs.iprules[ver] = cachedRead[[]IPRule]{epoch: epoch, val: val, err: err}
	rs.mu.Unlock()
	return val, err
}

// routeTable returns the trimmed content of one routing table, read once per
// epoch.
func (rs *readSet) routeTable(ctx context.Context, ver, table int) (string, error) {
	key := strconv.Itoa(ver) + "/" + strconv.Itoa(table)
	epoch := rs.m.epochNow()
	rs.mu.Lock()
	if c, ok := rs.routes[key]; ok && c.epoch == epoch {
		rs.mu.Unlock()
		return c.val, c.err
	}
	rs.mu.Unlock()
	val, err := rs.m.readRouteTable(ctx, ver, table)
	rs.mu.Lock()
	rs.routes[key] = cachedRead[string]{epoch: epoch, val: val, err: err}
	rs.mu.Unlock()
	return val, err
}

// nat returns the IPv4 nat table, reading it at most once per epoch. It is
// only ever called when hybrid mode is involved (configured or recorded on the
// lease): the classic TPROXY layout never touches the nat table, so no read is
// spent on it there.
func (rs *readSet) nat(ctx context.Context) (*Mangle, error) {
	epoch := rs.m.epochNow()
	rs.mu.Lock()
	if rs.natsnap != nil && rs.natsnap.epoch == epoch {
		c := *rs.natsnap
		rs.mu.Unlock()
		return c.val, c.err
	}
	rs.mu.Unlock()
	val, err := rs.m.readNat(ctx)
	rs.mu.Lock()
	rs.natsnap = &cachedRead[*Mangle]{epoch: epoch, val: val, err: err}
	rs.mu.Unlock()
	return val, err
}

// listenerReport verifies the transparent listeners of one family for one mode,
// reading /proc/net and the core's fd table at most once per epoch.
func (rs *readSet) listenerReport(ver int, leaseTicks uint64, hybrid bool) listenerReport {
	key := strconv.Itoa(ver) + "|" + modeTag(hybrid)
	epoch := rs.m.epochNow()
	rs.mu.Lock()
	if c, ok := rs.listen[key]; ok && c.epoch == epoch {
		rs.mu.Unlock()
		return c.val
	}
	rs.mu.Unlock()
	val := rs.m.listenerReport(ver, leaseTicks, hybrid)
	rs.mu.Lock()
	rs.listen[key] = cachedRead[listenerReport]{epoch: epoch, val: val}
	rs.mu.Unlock()
	return val
}

// modeTag names a data plane mode for cache keys and log lines.
func modeTag(hybrid bool) string {
	if hybrid {
		return "hybrid"
	}
	return "tproxy"
}

// ProbeResult is the three-state preflight outcome plus the chosen resources.
type ProbeResult struct {
	State     string   `json:"state"` // ready | conflict | unknown
	Unknown   []string `json:"unknown,omitempty"`
	Conflicts []string `json:"conflicts,omitempty"`
	Mark      string   `json:"mark,omitempty"`
	Table     int      `json:"table,omitempty"`
	Pref      int      `json:"pref,omitempty"`
	V4        bool     `json:"v4"`
	V6        bool     `json:"v6"`
	LAN4      []string `json:"lan4,omitempty"`
	LAN6      []string `json:"lan6,omitempty"`
	Orphan    bool     `json:"orphan"`
	OwnChains []string `json:"own_chains,omitempty"`
	Listeners bool     `json:"listeners"`
	// Hybrid reports the data plane mode this preflight was made for.
	Hybrid bool `json:"hybrid,omitempty"`
	// Tether reports whether this preflight was made for the hotspot / USB share
	// takeover, and TetherIfaces the shared interfaces it detected. An empty
	// list with Tether true is not an error: there is simply nothing to take
	// over right now.
	Tether       bool     `json:"tether,omitempty"`
	TetherIfaces []string `json:"tether_ifaces,omitempty"`
	// NatReady reports that the nat table and the REDIRECT target hybrid mode
	// needs are present and free; it is false outside hybrid mode.
	NatReady bool  `json:"nat_ready,omitempty"`
	Reads    int64 `json:"reads"`
	Writes   int64 `json:"writes"`
}

// Ready reports whether the data plane can be installed.
func (p *ProbeResult) Ready() bool { return p.State == "ready" }

func (p *ProbeResult) finish() *ProbeResult {
	p.Reads = 0
	p.Writes = 0
	if len(p.Unknown) > 0 {
		p.State = "unknown"
		return p
	}
	if len(p.Conflicts) > 0 {
		p.State = "conflict"
		return p
	}
	p.State = "ready"
	return p
}

// Probe performs the complete read-only preflight: mangle snapshots, RPDB
// rules, candidate tables, mark masks, sysctl, LAN discovery and listeners.
// Any unreadable answer is "unknown" and blocks every write.
func (m *Manager) Probe(ctx context.Context) (*ProbeResult, error) {
	l, err := LoadLease(m.leasePath)
	if err != nil {
		l = nil
	}
	return m.probe(ctx, l)
}

// probe is the shared preflight implementation. A valid lease makes the
// resources it owns invisible to conflict detection (they are ours and will be
// torn down), while anything else with our names stays an orphan.
func (m *Manager) probe(ctx context.Context, lease *Lease) (*ProbeResult, error) {
	return m.probeWith(ctx, lease, m.newReadSet())
}

// probeWith is the shared preflight over an existing read set, so a caller that
// already read the mangle tables or the RPDB rules does not read them again.
func (m *Manager) probeWith(ctx context.Context, lease *Lease, rs *readSet) (*ProbeResult, error) {
	res := &ProbeResult{Hybrid: m.hybrid, Tether: m.tether}
	defer func() {
		res.Reads = m.Reads()
		res.Writes = m.Writes()
	}()

	// Address family availability. IPv6 support is decided by stack.IPv6: the
	// proc knob is only evidence, a genuinely missing tree means "no IPv6" and
	// an unreadable one is an error that blocks every write instead of being
	// guessed as "enabled".
	v6, v6err := rs.ipv6()
	if v6err != nil {
		res.Unknown = append(res.Unknown, "IPv6 能力探测失败: "+v6err.Error())
		return res.finish(), nil
	}
	res.V6 = v6
	res.V4 = true

	// 0. A lease written by the retired uid layout is reported as a conflict:
	//    it is readable and is never touched, but it cannot be taken over by
	//    this model, so a preflight must not call the system ready.
	if lease.IsLegacyUID() {
		res.Conflicts = append(res.Conflicts,
			"旧版分应用租约（旧 UID 规则模型）不兼容本版本，请先用旧版本执行停止接管（sb stop / 关闭代理）")
	}

	// 1. Required binaries.
	need := []string{"iptables", "ip"}
	if res.V6 {
		need = append(need, "ip6tables")
	}
	for _, b := range need {
		if _, err := m.Lookup(b); err != nil {
			res.Conflicts = append(res.Conflicts, "缺少命令 "+b)
		}
	}
	if len(res.Conflicts) > 0 {
		return res.finish(), nil
	}

	// 2. Full mangle snapshots (proves absence of candidate objects).
	m4, err := rs.snapshot(ctx, 4)
	if err != nil {
		res.Unknown = append(res.Unknown, "iptables mangle 表读取失败: "+err.Error())
	}
	var m6 *Mangle
	if res.V6 {
		m6, err = rs.snapshot(ctx, 6)
		if err != nil {
			res.Unknown = append(res.Unknown, "ip6tables mangle 表读取失败: "+err.Error())
		}
	}
	if len(res.Unknown) > 0 {
		return res.finish(), nil
	}

	// 3. Kernel feature support.
	for _, ver := range []int{4, 6} {
		if ver == 6 && !res.V6 {
			continue
		}
		if err := m.checkCapabilities(ctx, ver); err != nil {
			res.Conflicts = append(res.Conflicts, err.Error())
		}
	}

	// 3b. Hybrid mode needs the nat table and a REDIRECT target that accepts
	//     --to-ports. This is checked here, before any write, and a missing nat
	//     table is a conflict: hybrid mode is never silently downgraded to the
	//     classic TPROXY layout. The nat table is read only in hybrid mode, so
	//     the classic mode spends no read on it.
	if m.hybrid {
		nat, nerr := rs.nat(ctx)
		if nerr != nil {
			res.Unknown = append(res.Unknown, "iptables nat 表读取失败: "+nerr.Error())
		} else if capNat(ctx, m, &res.Conflicts) {
			// A foreign redirect into our port (or a rule of a lease that does
			// not own the nat hook) would compete with ours: refuse to commit
			// instead of sharing the port.
			for _, chain := range chainList(nat) {
				if strings.HasPrefix(chain, OwnChainPrefix) {
					continue
				}
				for _, rule := range nat.Rules(chain) {
					if !natRuleTargetsRedirectPort(rule) {
						continue
					}
					if natRuleIsOurs(lease, rule) {
						continue
					}
					res.Conflicts = append(res.Conflicts,
						"端口 "+strconv.Itoa(RedirectPort)+" 已被 nat "+chain+" 链的 REDIRECT 规则占用: "+strings.Join(rule, " "))
				}
			}
			// An NSB_ chain in the nat table that the lease does not account
			// for is an unknown own chain and a conflict: it is never deleted
			// and never reused. A chain the lease owns (NSB_TETHER_NAT of an
			// active hybrid tether lease) is skipped here and verified by the
			// read-back instead.
			for _, chain := range natResidue(nat, lease) {
				res.Conflicts = append(res.Conflicts, "nat 表存在未知的自有链 "+chain)
			}
			if len(res.Unknown) == 0 && len(res.Conflicts) == 0 {
				res.NatReady = true
			}
		}
		if len(res.Unknown) > 0 {
			return res.finish(), nil
		}
	}

	// 4. RPDB rules for both families.
	rules4, err := rs.ipRules(ctx, 4)
	if err != nil {
		res.Unknown = append(res.Unknown, "ip -4 rule show 失败: "+err.Error())
	}
	var rules6 []IPRule
	if res.V6 {
		rules6, err = rs.ipRules(ctx, 6)
		if err != nil {
			res.Unknown = append(res.Unknown, "ip -6 rule show 失败: "+err.Error())
		}
	}

	// 5. rp_filter must be 0; we never write sysctl.
	for _, p := range []string{"net/ipv4/conf/all/rp_filter", "net/ipv4/conf/lo/rp_filter"} {
		v, err := m.readFile("sys/" + p)
		if err != nil {
			res.Unknown = append(res.Unknown, "无法读取 "+p)
			continue
		}
		if v != "0" {
			res.Conflicts = append(res.Conflicts, "sys."+strings.ReplaceAll(p, "/", ".")+"="+v+"（不修改 sysctl）")
		}
	}
	if len(res.Unknown) > 0 {
		return res.finish(), nil
	}

	// 6. Existing own chains without a lease = orphan, never silently reused.
	var own []string
	own = append(own, ownResidue(m4, 4, lease)...)
	if m6 != nil {
		own = append(own, ownResidue(m6, 6, lease)...)
	}
	if len(own) > 0 {
		res.Orphan = true
		res.OwnChains = own
	}

	// 7. TPROXY port already used by a foreign rule?
	for _, snap := range []*Mangle{m4, m6} {
		if snap == nil {
			continue
		}
		for _, chain := range chainList(snap) {
			if strings.HasPrefix(chain, OwnChainPrefix) {
				continue
			}
			for _, rule := range snap.Rules(chain) {
				line := strings.Join(rule, " ")
				if strings.Contains(line, "--on-port "+strconv.Itoa(TProxyPort)) {
					res.Conflicts = append(res.Conflicts, fmt.Sprintf("端口 %d 已被 %s 链的 TPROXY 规则占用", TProxyPort, chain))
				}
			}
		}
	}

	// 8. Mark candidates against RPDB and reachable mangle masks.
	var masks []uint32
	for _, r := range append(append([]IPRule{}, rules4...), rules6...) {
		if r.HasMark {
			if leaseOwnsRule(lease, r) {
				continue
			}
			masks = append(masks, r.FWMask)
		}
	}
	// A foreign rule that writes a mark, or (in hybrid mode) matches one,
	// occupies every bit of its mask. The match half matters for hybrid mode:
	// the bit is the connmark handover between the classification chain and the
	// nat redirect, so a foreign nat rule — or a mangle rule reachable from
	// OUTPUT — reading it competes with ours. Rules the lease owns and
	// NakedSB's own chains are skipped, so a committed hybrid lease never makes
	// its own bit look taken on the next pass.
	var nat *Mangle
	if m.hybrid {
		if s, nerr := rs.nat(ctx); nerr == nil {
			nat = s
		}
	}
	contentions := markContentions(lease, m4, m6, nat, m.hybrid)
	for _, c := range contentions {
		masks = append(masks, c.Mask)
	}
	for _, cand := range MarkCandidates {
		bit := parseMarkValue(cand)
		free := true
		for _, mask := range masks {
			if mask != 0 && mask&bit != 0 {
				free = false
				break
			}
		}
		if free {
			res.Mark = cand
			break
		}
	}
	if res.Mark == "" {
		res.Conflicts = append(res.Conflicts, "mark 候选位均被现有 RPDB/iptables 规则占用")
	}

	// 8b. The resources the existing lease actually uses must still be
	//     exclusive. This is deliberately independent of the candidate chosen
	//     above: another preferred bit proves nothing about a conflict, and an
	//     occupied candidate proves nothing about the bit in use. A lease whose
	//     bit, RPDB priority or routing table is claimed by another module cannot
	//     be re-committed, migrated or torn down by an automatic path.
	if lease != nil {
		bit := parseMarkValue(lease.Mark)
		if bit != 0 {
			for _, c := range contentions {
				if leaseMarkContentions(lease, c) {
					res.Conflicts = append(res.Conflicts, markConflictDetail(lease, c))
				}
			}
		}
		for _, fam := range []struct {
			ver   int
			rules []IPRule
		}{{4, rules4}, {6, rules6}} {
			if fam.ver == 4 && !lease.V4 || fam.ver == 6 && !lease.V6 {
				continue
			}
			for _, r := range fam.rules {
				if leaseOwnsRule(lease, r) {
					continue
				}
				samePref := r.HasPref && r.Pref == lease.Pref
				sameTable := r.Table != 0 && r.Table == lease.Table
				if samePref && sameTable {
					// Our own slot with a drifted mark: damage, not a
					// coexistence conflict (reported by the verification).
					continue
				}
				switch {
				case samePref:
					res.Conflicts = append(res.Conflicts, Bin(fam.ver)+" 活动租约使用的 RPDB 优先级 "+
						strconv.Itoa(lease.Pref)+" 被其它规则占用: "+r.Raw)
				case sameTable:
					res.Conflicts = append(res.Conflicts, Bin(fam.ver)+" 活动租约使用的路由表 "+
						strconv.Itoa(lease.Table)+" 被其它 RPDB 规则引用: "+r.Raw)
				case r.HasMark && bit != 0 && r.FWMask&bit != 0:
					res.Conflicts = append(res.Conflicts, Bin(fam.ver)+" 活动租约使用的 fwmark "+
						lease.Mark+" 被其它 RPDB 规则占用: "+r.Raw)
				}
			}
		}
	}

	// 9. RPDB priority slot.
	usedPref := map[int]bool{}
	for _, r := range append(append([]IPRule{}, rules4...), rules6...) {
		if r.HasPref && !leaseOwnsRule(lease, r) {
			usedPref[r.Pref] = true
		}
	}
	for p := PrefMin; p <= PrefMax; p++ {
		if !usedPref[p] {
			res.Pref = p
			break
		}
	}
	if res.Pref == 0 {
		res.Conflicts = append(res.Conflicts, fmt.Sprintf("RPDB 优先级区间 %d-%d 无空位", PrefMin, PrefMax))
	}

	// 10. Routing table candidate: cross-check RPDB and per-table routes.
	if len(res.Conflicts) == 0 && len(res.Unknown) == 0 {
		table, conflict, unknown := rs.selectTable(ctx, rules4, rules6, res.V6, lease)
		switch {
		case unknown != "":
			res.Unknown = append(res.Unknown, unknown)
		case conflict != "":
			res.Conflicts = append(res.Conflicts, conflict)
		default:
			res.Table = table
		}
	}
	if len(res.Unknown) > 0 || len(res.Conflicts) > 0 {
		return res.finish(), nil
	}

	// 11. Directly connected subnets for the LAN exceptions.
	lan4, err := rs.discoverLAN(ctx, 4)
	if err != nil {
		res.Unknown = append(res.Unknown, "ip -4 -o addr show 失败: "+err.Error())
	}
	var lan6 []string
	if res.V6 {
		lan6, err = rs.discoverLAN(ctx, 6)
		if err != nil {
			res.Unknown = append(res.Unknown, "ip -6 -o addr show 失败: "+err.Error())
		}
	}
	res.LAN4, res.LAN6 = lan4, lan6

	// 11b. Shared interfaces of the hotspot / USB share takeover. The link list
	//      is read only when tether takeover is configured, so the classic
	//      layout spends no read on it. No detected interface is a valid result:
	//      nothing is created then and the next network event brings the
	//      interface up. An unreadable link list is unknown, never "no share".
	if m.tether {
		ifaces, lerr := rs.tetherIfaces(ctx)
		if lerr != nil {
			res.Unknown = append(res.Unknown, "ip -o link show 失败: "+lerr.Error())
		} else {
			res.TetherIfaces = ifaces
		}
	}

	// 12. Transparent listeners (informational here, verified after commit).
	res.Listeners = m.listenersReady(rs, res.V4, res.V6, m.hybrid)
	return res.finish(), nil
}

func chainList(m *Mangle) []string {
	out := make([]string, 0, len(m.Chains))
	for c := range m.Chains {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// readFail turns a non-zero query result into an error. A lock timeout is
// named explicitly, so an unreadable table stays "unknown, retry later" with a
// cause a human can act on.
func readFail(name string, args []string, res Result) error {
	cmd := name + " " + strings.Join(XtablesArgs(name, args), " ")
	if isLockTimeout(name, res) {
		return fmt.Errorf("%s: %s", cmd, (&lockTimeoutError{cmd: cmd}).Error())
	}
	return fmt.Errorf("%s 退出码 %d: %s", cmd, res.Code, strings.TrimSpace(res.Out))
}

// readMangle performs the actual `-t mangle -S` read.
func (m *Manager) readMangle(ctx context.Context, ver int) (*Mangle, error) {
	args := []string{"-t", MangleTable, "-S"}
	res, err := m.run(ctx, Bin(ver), args...)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, readFail(Bin(ver), args, res)
	}
	return ParseMangle(res.Out)
}

// readNat performs the actual `iptables -t nat -S` read. A failed read is an
// error: an unreadable nat table is unknown, never "no rules there".
func (m *Manager) readNat(ctx context.Context) (*Mangle, error) {
	args := []string{"-t", NatTable, "-S"}
	res, err := m.run(ctx, Bin(4), args...)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, readFail(Bin(4), args, res)
	}
	return ParseTable(res.Out)
}

// natRuleTargetsRedirectPort reports whether a nat rule redirects to our
// redirect port, i.e. whether it competes with the hybrid hook.
func natRuleTargetsRedirectPort(rule []string) bool {
	target := jumpTarget(rule)
	if target != "REDIRECT" {
		return false
	}
	for i := 0; i+1 < len(rule); i++ {
		if rule[i] == "--to-ports" && rule[i+1] == strconv.Itoa(RedirectPort) {
			return true
		}
	}
	return false
}

// natRuleIsOurs reports whether a nat rule is exactly the hook the given lease
// owns. Anything else redirecting to our port is foreign.
func natRuleIsOurs(l *Lease, rule []string) bool {
	if l == nil || !l.Hybrid || !l.Owns(natLeaseKey) {
		return false
	}
	want := normalizeRule(NatHookLine(l.Params(), 4))
	got := normalizeRule(ruleLine(NatHookChain, rule))
	return want != "" && got == want
}

// capNat checks the nat/REDIRECT capability hybrid mode depends on. A missing
// capability is a conflict and never a reason to fall back to the classic
// layout.
func capNat(ctx context.Context, m *Manager, conflicts *[]string) bool {
	res, err := m.run(ctx, Bin(4), "-t", NatTable, "-p", "tcp", "-j", "REDIRECT", "-h")
	if err != nil {
		*conflicts = append(*conflicts, "iptables nat/REDIRECT 能力探测失败（不会自动回退旧模式）: "+err.Error())
		return false
	}
	if !strings.Contains(res.Out, "--to-ports") || res.Code != 0 {
		*conflicts = append(*conflicts, "iptables 缺少 nat 表或 REDIRECT 的 --to-ports 支持（不会自动回退旧模式）")
		return false
	}
	return true
}

// readRouteTable performs the actual `ip -4/-6 route show table T` read and
// returns the trimmed content.
func (m *Manager) readRouteTable(ctx context.Context, ver, table int) (string, error) {
	flag := "-4"
	if ver == 6 {
		flag = "-6"
	}
	args := []string{flag, "route", "show", "table", strconv.Itoa(table)}
	res, err := m.run(ctx, "ip", args...)
	if err != nil {
		return "", err
	}
	if res.Code != 0 {
		return "", readFail("ip", args, res)
	}
	return strings.TrimSpace(res.Out), nil
}

func (m *Manager) checkCapabilities(ctx context.Context, ver int) error {
	bin := Bin(ver)
	res, err := m.run(ctx, bin, "-t", MangleTable, "-p", "tcp", "-j", "TPROXY", "-h")
	if err != nil {
		return fmt.Errorf("%s 无法执行: %v", bin, err)
	}
	if !strings.Contains(res.Out, "--tproxy-mark") {
		return fmt.Errorf("%s 缺少 TPROXY 的 --tproxy-mark 支持", bin)
	}
	res, err = m.run(ctx, bin, "-t", MangleTable, "-m", "connmark", "-h")
	if err != nil {
		return fmt.Errorf("%s 无法执行: %v", bin, err)
	}
	if !strings.Contains(res.Out, "--mark") {
		return fmt.Errorf("%s 缺少 connmark 匹配", bin)
	}
	res, err = m.run(ctx, bin, "-t", MangleTable, "-j", "CONNMARK", "-h")
	if err != nil {
		return fmt.Errorf("%s 无法执行: %v", bin, err)
	}
	if !strings.Contains(res.Out, "--set-xmark") {
		return fmt.Errorf("%s 缺少 CONNMARK 的 --set-xmark 支持", bin)
	}
	return nil
}

// readIPRules performs the actual `ip -4/-6 rule show` read.
func (m *Manager) readIPRules(ctx context.Context, ver int) ([]IPRule, error) {
	flag := "-4"
	if ver == 6 {
		flag = "-6"
	}
	args := []string{flag, "rule", "show"}
	res, err := m.run(ctx, "ip", args...)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, readFail("ip", args, res)
	}
	return ParseIPRules(res.Out), nil
}

// selectTable picks the first candidate table unused by both families. A failed
// query is unknown, never "free".
func (rs *readSet) selectTable(ctx context.Context, rules4, rules6 []IPRule, v6 bool, lease *Lease) (table int, conflict, unknown string) {
	used := map[int]bool{}
	for _, r := range append(append([]IPRule{}, rules4...), rules6...) {
		if r.Table != 0 && !leaseOwnsRule(lease, r) {
			used[r.Table] = true
		}
	}
	for _, t := range TableCandidates {
		if used[t] {
			continue
		}
		if lease != nil && t == lease.Table {
			// Our own table; it is released by the rollback before commit.
			return t, "", ""
		}
		occupied := false
		failed := false
		for _, ver := range []int{4, 6} {
			if ver == 6 && !v6 {
				continue
			}
			flag := "-4"
			if ver == 6 {
				flag = "-6"
			}
			content, err := rs.routeTable(ctx, ver, t)
			if err != nil {
				unknown = fmt.Sprintf("ip %s route show table %d 查询失败", flag, t)
				failed = true
				break
			}
			if content != "" {
				occupied = true
				break
			}
		}
		if failed {
			return 0, "", unknown
		}
		if !occupied {
			return t, "", ""
		}
	}
	return 0, "路由表候选均被占用", ""
}

func (rs *readSet) discoverLAN(ctx context.Context, ver int) ([]string, error) {
	m := rs.m
	args := []string{"-4", "-o", "addr", "show"}
	if ver == 6 {
		args = []string{"-6", "-o", "addr", "show", "scope", "global"}
	}
	res, err := m.run(ctx, "ip", args...)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, readFail("ip", args, res)
	}
	return LANEntries(ParseAddrShow(res.Out, ver), ver), nil
}

// readLinks performs the actual `ip -o link show` read and returns the
// interface names.
func (m *Manager) readLinks(ctx context.Context) ([]string, error) {
	args := []string{"-o", "link", "show"}
	res, err := m.run(ctx, "ip", args...)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, readFail("ip", args, res)
	}
	return ParseLinkShow(res.Out), nil
}

// tetherIfaces returns the shared interfaces of the tether takeover, reading
// the link list at most once per epoch.
func (rs *readSet) tetherIfaces(ctx context.Context) ([]string, error) {
	epoch := rs.m.epochNow()
	rs.mu.Lock()
	if rs.links != nil && rs.links.epoch == epoch {
		c := *rs.links
		rs.mu.Unlock()
		return c.val, c.err
	}
	rs.mu.Unlock()
	names, err := rs.m.readLinks(ctx)
	var val []string
	if err == nil {
		val = FilterTetherIfaces(names)
	}
	rs.mu.Lock()
	rs.links = &cachedRead[[]string]{epoch: epoch, val: val, err: err}
	rs.mu.Unlock()
	return val, err
}

// listenersReady checks /proc/net for the transparent listener sockets of one
// mode. It is a readiness probe (sockets present), not an ownership verdict.
func (m *Manager) listenersReady(rs *readSet, v4, v6, hybrid bool) bool {
	if v4 && !rs.listenerReport(4, 0, hybrid).Present() {
		return false
	}
	if v6 && !rs.listenerReport(6, 0, hybrid).Present() {
		return false
	}
	return true
}

// leaseOwnsRule reports whether an RPDB entry belongs to the given lease.
func leaseOwnsRule(l *Lease, r IPRule) bool {
	if l == nil || !r.HasPref || !r.HasMark {
		return false
	}
	return r.Pref == l.Pref && r.FWMark == parseMarkValue(l.Mark) && r.Table == l.Table
}

// ownedNatChains lists the nat table chains a lease proves ownership of. Only
// the IPv4 hybrid tether path owns a nat chain; the nat OUTPUT redirect hook is
// a builtin rule, not a chain, so it is not part of this set.
func ownedNatChains(l *Lease) map[string]bool {
	out := map[string]bool{}
	if l == nil {
		return out
	}
	if l.Owns(tetherNatLeaseKey) {
		out[ChainTetherNat] = true
	}
	return out
}

// natResidue returns the NakedSB chains of the nat table that no lease accounts
// for: an unowned nat chain is a residue and never becomes a conflict to be
// resolved by guessing.
func natResidue(nat *Mangle, l *Lease) []string {
	owned := ownedNatChains(l)
	var out []string
	for _, c := range nat.OwnChains() {
		if owned[c] {
			continue
		}
		out = append(out, c)
	}
	return out
}

// ownedChains lists the chain names a lease proves ownership of.
func ownedChains(l *Lease, ver int) map[string]bool {
	out := map[string]bool{}
	if l == nil {
		return out
	}
	fam := strconv.Itoa(ver)
	if l.Owns(fam + "OUT") {
		out[ChainOut] = true
	}
	if l.Owns(fam + "PRE") {
		out[ChainPre] = true
	}
	// The dispatch chain exists only in uid scope, and it is owned exactly like
	// the other chains: without this entry a lease of this version would see
	// its own NSB_UID as an unowned residue on the next preflight.
	if l.Owns(fam + "UID") {
		out[ChainUID] = true
	}
	// The tether chain is owned the same way: without this entry a lease that
	// took over a shared interface would see its own NSB_TETHER as an unowned
	// residue on the next preflight.
	if l.Owns(tetherLeaseKey(ver)) {
		out[TetherChain(ver)] = true
	}
	return out
}

// ownResidue returns NSB_ chains that no lease accounts for.
func ownResidue(snap *Mangle, ver int, l *Lease) []string {
	owned := ownedChains(l, ver)
	var out []string
	for _, c := range snap.OwnChains() {
		if owned[c] {
			continue
		}
		out = append(out, c)
	}
	return out
}
