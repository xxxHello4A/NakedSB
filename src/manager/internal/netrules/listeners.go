package netrules

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Listener ownership outcomes. A listener on the transparent port only proves
// that *something* is listening; only OwnerCore proves the current core owns it.
const (
	OwnerCore    = "owned"
	OwnerForeign = "foreign"
	OwnerUnknown = "unknown"
)

// readWholeFile reads a small proc-style file.
func readWholeFile(path string) ([]byte, error) { return os.ReadFile(path) }

// listenerReport is the verified state of one family's transparent listeners.
type listenerReport struct {
	Known     bool   `json:"known"`
	TCP       bool   `json:"tcp"`
	UDP       bool   `json:"udp"`
	TCPOwned  bool   `json:"tcp_owned"`
	UDPOwned  bool   `json:"udp_owned"`
	Ownership string `json:"ownership,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// Present reports whether both protocols have a listener socket on the
// transparent port. It says nothing about ownership and is only used by the
// bounded "core is ready" wait, never as a verification result.
func (l listenerReport) Present() bool { return l.Known && l.TCP && l.UDP }

// Owned reports whether listeners exist and every socket on the transparent
// port belongs to the current core process: its pid is alive, its start time
// matches the recorded one (so a recycled pid cannot pass) and each listening
// socket inode appears in that process's fd table.
func (l listenerReport) Owned() bool {
	return l.Present() && l.Ownership == OwnerCore && l.TCPOwned && l.UDPOwned
}

// OK is the verification form used by Status: listening is not enough, the
// socket must be proven to belong to the core. Ownership that cannot be proven
// is unknown, never OK.
func (l listenerReport) OK() bool { return l.Owned() }

// procStartTicks reads field 22 (starttime) of /proc/<pid>/stat, the identity
// that distinguishes a live process from a recycled pid.
func procStartTicks(statPath string) (uint64, bool) {
	data, err := os.ReadFile(statPath)
	if err != nil {
		return 0, false
	}
	s := string(data)
	// The comm field may contain spaces and parentheses, so start after the
	// last ')'. Field 3 (state) follows, which puts field 22 at index 19.
	idx := strings.LastIndex(s, ")")
	if idx < 0 || idx+2 >= len(s) {
		return 0, false
	}
	fields := strings.Fields(s[idx+2:])
	if len(fields) < 20 {
		return 0, false
	}
	v, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// coreProcess reads the identity of the core process: its start time and the
// set of socket inodes it currently owns.
func (m *Manager) coreProcess(pid int) (inodes map[string]bool, startTicks uint64, ok bool) {
	dir := filepath.Join(m.procRoot, strconv.Itoa(pid))
	startTicks, ok = procStartTicks(filepath.Join(dir, "stat"))
	if !ok {
		return nil, 0, false
	}
	fdDir := filepath.Join(dir, "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil, 0, false
	}
	inodes = map[string]bool{}
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join(fdDir, e.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")] = true
		}
	}
	return inodes, startTicks, true
}

// currentCoreTicks returns the start time of the current core process. The
// daemon may supply it (Options.CoreStart); otherwise it is read from the proc
// tree so a lease created by this manager records the identity it verified.
func (m *Manager) currentCoreTicks() uint64 {
	if m.coreStart != nil {
		if t := m.coreStart(); t != 0 {
			return t
		}
	}
	pid := 0
	if m.corePID != nil {
		pid = m.corePID()
	}
	if pid <= 0 {
		return 0
	}
	ticks, ok := procStartTicks(filepath.Join(m.procRoot, strconv.Itoa(pid), "stat"))
	if !ok {
		return 0
	}
	return ticks
}

// expectedCoreTicks is the start time the listener must belong to: the live
// value from Options.CoreStart when provided, otherwise the one recorded in
// the lease at commit time.
func (m *Manager) expectedCoreTicks(leaseTicks uint64) uint64 {
	if m.coreStart != nil {
		if t := m.coreStart(); t != 0 {
			return t
		}
	}
	return leaseTicks
}

// listenerWant is the socket set one family must own in one mode: the TCP port
// and the addresses that TCP socket may be bound to, plus the UDP port, which
// is always the TPROXY port bound to the family's loopback address.
type listenerWant struct {
	TCPPort int
	UDPPort int
	TCPIPs  []string
	UDPIP   string
}

// listenerWantFor derives the required sockets:
//   - classic mode, both families: TCP and UDP on 7893, bound to the family's
//     loopback address (the TPROXY on-ip);
//   - hybrid mode, IPv4: TCP on the redirect port 7892, bound to the loopback
//     address (nothing listens 7893 for TCP any more, so requiring it would
//     demand a socket the core must not have) and UDP on 7893;
//   - hybrid mode, IPv6: unchanged, TCP and UDP on 7893.
//
// Every socket must be bound to the loopback address of its family: REDIRECT
// rewrites the destination of a locally generated packet to 127.0.0.1:7892, so
// a wildcard binding would also accept connections from other interfaces, and
// xt_TPROXY only delivers to a socket bound to the --on-ip address. A wildcard
// listener is therefore not accepted as proof that the redirect path works.
func listenerWantFor(ver int, hybrid bool) listenerWant {
	if ver == 4 && hybrid {
		return listenerWant{TCPPort: RedirectPort, UDPPort: TProxyPort, TCPIPs: []string{TProxyOnIP[4]}, UDPIP: TProxyOnIP[4]}
	}
	return listenerWant{TCPPort: TProxyPort, UDPPort: TProxyPort, TCPIPs: []string{TProxyOnIP[ver]}, UDPIP: TProxyOnIP[ver]}
}

// listenerReport verifies /proc/net/{tcp,udp,tcp6,udp6} for the sockets of one
// mode and then proves ownership of every socket found: the current core pid,
// its start time and the socket inodes in its fd table must all agree. Anything
// that cannot be verified is reported as unknown, never as healthy.
func (m *Manager) listenerReport(ver int, leaseTicks uint64, hybrid bool) listenerReport {
	rep := listenerReport{Ownership: OwnerUnknown}
	tcpFile, udpFile := "net/tcp", "net/udp"
	if ver == 6 {
		tcpFile, udpFile = "net/tcp6", "net/udp6"
	}
	want := listenerWantFor(ver, hybrid)
	tcpOut, err := m.readFile(tcpFile)
	if err != nil {
		rep.Detail = "无法读取 " + tcpFile
		return rep
	}
	udpOut, err := m.readFile(udpFile)
	if err != nil {
		rep.Detail = "无法读取 " + udpFile
		return rep
	}
	rep.Known = true
	tcpIPOK := func(ip string) bool {
		for _, w := range want.TCPIPs {
			if sameIP(ip, w) {
				return true
			}
		}
		return false
	}
	var tcpInodes, udpInodes []string
	for _, l := range ParseProcNet(tcpOut, "tcp") {
		if l.Port != want.TCPPort || l.State != "0A" || !tcpIPOK(l.IP) {
			continue
		}
		rep.TCP = true
		tcpInodes = append(tcpInodes, l.Inode)
	}
	for _, l := range ParseProcNet(udpOut, "udp") {
		if l.Port != want.UDPPort || l.State != "07" || !sameIP(l.IP, want.UDPIP) {
			continue
		}
		rep.UDP = true
		udpInodes = append(udpInodes, l.Inode)
	}
	if !rep.Present() {
		rep.Detail = "未发现透明监听（TCP " + strconv.Itoa(want.TCPPort) + " / UDP " + strconv.Itoa(want.UDPPort) + "）"
		return rep
	}

	// Ownership: pid + start time + socket inodes.
	pid := 0
	if m.corePID != nil {
		pid = m.corePID()
	}
	if pid <= 0 {
		rep.Detail = "核心进程不可用，无法核验监听归属"
		return rep
	}
	inodes, ticks, ok := m.coreProcess(pid)
	if !ok {
		rep.Detail = "无法读取核心进程信息，无法核验监听归属"
		return rep
	}
	wantTicks := m.expectedCoreTicks(leaseTicks)
	if wantTicks == 0 {
		rep.Detail = "缺少核心启动时间，无法核验监听归属"
		return rep
	}
	if ticks != wantTicks {
		rep.Detail = "核心启动时间不匹配（pid 可能被复用），无法核验监听归属"
		return rep
	}
	// Every socket on the port must be ours: a foreign listener would then
	// receive the TPROXY traffic instead of the core.
	all := func(list []string) (bool, []string) {
		if len(list) == 0 {
			return false, nil
		}
		ok := true
		var foreign []string
		for _, ino := range list {
			if !inodes[ino] {
				ok = false
				foreign = append(foreign, ino)
			}
		}
		return ok, foreign
	}
	tcpOwned, f1 := all(tcpInodes)
	udpOwned, f2 := all(udpInodes)
	rep.TCPOwned, rep.UDPOwned = tcpOwned, udpOwned
	foreign := append(f1, f2...)
	switch {
	case tcpOwned && udpOwned && len(foreign) == 0:
		rep.Ownership = OwnerCore
	case len(foreign) > 0:
		rep.Ownership = OwnerForeign
		rep.Detail = "端口 " + strconv.Itoa(want.TCPPort) + "/" + strconv.Itoa(want.UDPPort) +
			" 的监听 socket 不属于当前核心: inode " + strings.Join(foreign, ",")
	default:
		rep.Ownership = OwnerUnknown
		rep.Detail = "无法确认监听归属"
	}
	return rep
}

// ListenerSummary renders the per-family listener verification verdict for
// startup-timeout logs: the same report OwnedReady evaluates, in text form, so
// a device with an unexpected /proc/net layout can be diagnosed from the log
// alone. It never writes anything.
func (m *Manager) ListenerSummary(v4, v6 bool) string {
	rs := m.newReadSet()
	ticks := m.currentCoreTicks()
	var parts []string
	if v4 {
		parts = append(parts, "v4: "+listenerReportText(rs.listenerReport(4, ticks, m.hybrid)))
	}
	if v6 {
		parts = append(parts, "v6: "+listenerReportText(rs.listenerReport(6, ticks, m.hybrid)))
	}
	if len(parts) == 0 {
		return "未请求任何监听族"
	}
	return strings.Join(parts, "；")
}

// listenerReportText condenses one report into a single log-friendly phrase.
func listenerReportText(r listenerReport) string {
	if r.Detail != "" {
		return r.Detail
	}
	if !r.Known {
		return "无法读取监听表"
	}
	own := r.Ownership
	if own == "" {
		own = OwnerUnknown
	}
	return "TCP=" + yesNo(r.TCP) + " UDP=" + yesNo(r.UDP) + " 归属=" + own
}

func yesNo(b bool) string {
	if b {
		return "是"
	}
	return "否"
}

func sameIP(a, b string) bool {
	if a == b {
		return true
	}
	// Normalise "::1" vs "0:0:0:0:0:0:0:1".
	return normalizeIP(a) == normalizeIP(b)
}

func normalizeIP(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if strings.HasPrefix(s, "::ffff:") {
		return strings.TrimPrefix(s, "::ffff:")
	}
	return s
}

// ListenersReady reports whether the transparent listeners exist for the
// requested families. It is a readiness probe used while waiting (bounded) for
// a freshly started core, so it only requires the sockets to be present; the
// ownership verdict is part of Status.
func (m *Manager) ListenersReady(v4, v6 bool) bool {
	return m.listenersReady(m.newReadSet(), v4, v6, m.hybrid)
}

// OwnedReady is the strict readiness verdict of the transparent listeners,
// used right after a commit before anything is reported as up. For every
// requested family it requires both sockets on the transparent port, a live
// core pid, a core start time that matches the identity this manager knows
// (Options.CoreStart, or the identity recorded at commit time) and every
// listening inode on the port present in that process's fd table. Anything that
// cannot be proven is false, never true.
func (m *Manager) OwnedReady(v4, v6 bool) bool {
	if !v4 && !v6 {
		return false
	}
	rs := m.newReadSet()
	leaseTicks := m.currentCoreTicks()
	if v4 && !rs.listenerReport(4, leaseTicks, m.hybrid).Owned() {
		return false
	}
	if v6 && !rs.listenerReport(6, leaseTicks, m.hybrid).Owned() {
		return false
	}
	return true
}

// OwnedReadyFor is OwnedReady for an explicit mode. It exists for callers that
// verify the sockets of the mode recorded on a lease instead of the mode
// currently configured.
func (m *Manager) OwnedReadyFor(v4, v6, hybrid bool) bool {
	if !v4 && !v6 {
		return false
	}
	rs := m.newReadSet()
	leaseTicks := m.currentCoreTicks()
	if v4 && !rs.listenerReport(4, leaseTicks, hybrid).Owned() {
		return false
	}
	if v6 && !rs.listenerReport(6, leaseTicks, hybrid).Owned() {
		return false
	}
	return true
}
