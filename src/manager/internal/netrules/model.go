// Package netrules is the NakedSB transparent-proxy data plane. It is a faithful
// Go port of the verified v0.1 iptables-legacy logic, hardened with three-state
// preflight, an ownership lease and read-back verification. It never touches the
// real network in tests: every command goes through an Executor.
package netrules

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Data plane constants shared with the module and the configuration.
const (
	ChainOut = "NSB_OUT"
	ChainPre = "NSB_PRE"
	// ChainUID is the per-UID dispatch chain used in uid scope. OUTPUT jumps
	// into it, every managed UID gets its own positive --uid-owner rule that
	// jumps into NSB_OUT, and the final RETURN lets every other UID fall back
	// to the untouched output path. One rule per UID keeps every single line
	// small and keeps the takeover scope auditable rule by rule.
	ChainUID = "NSB_UID"
	// ChainTether is the hotspot / USB share takeover chain (IPv4) and
	// ChainTether6 its IPv6 counterpart: one PREROUTING entry per shared
	// interface jumping into it, and one block of rules per interface inside
	// (DNS 53 first, then the DHCP / reserved / LAN exceptions, then the
	// protocol-explicit TPROXY rules). The two chains only exist while tether
	// takeover is enabled *and* at least one shared interface was detected; with
	// no interface nothing is created at all.
	ChainTether  = "NSB_TETHER"
	ChainTether6 = "NSB_TETHER6"
	// ChainTetherNat is the nat table chain of the IPv4 hybrid tether path: the
	// nat PREROUTING entries of the shared interfaces jump into it for TCP, and
	// it redirects the remaining TCP to the hybrid redirect port after the same
	// exception set the mangle tether chain applies (DNS 53 first, then reserved
	// and connected LAN destinations). IPv6 never has a nat object (Android's
	// ip6tables has no nat table) and the classic tproxy mode takes tether TCP
	// over the mangle TPROXY path, so the chain only exists in IPv4 hybrid mode
	// with tether takeover active.
	ChainTetherNat = "NSB_TETHER_NAT"
	TProxyPort     = 7893
	// RedirectPort is the IPv4 TCP redirect port of the hybrid mode: nat
	// OUTPUT REDIRECT sends locally generated, connmark-tagged TCP to
	// 127.0.0.1:7892 instead of transparently proxying it. It is used for
	// IPv4 only and only when hybrid mode is requested.
	RedirectPort = 7892
	MixedPort    = 7890
	CoreUID      = 0
	CoreGID      = 17999
	FakeIP4      = "198.19.0.0/16"

	// LogPrefix is used on every message this package emits.
	LogPrefix = "nakedsb"

	// WarnSharedDNSUID is the warning reported for uid scope. Android resolves
	// app DNS through the shared system resolver (netd, uid 0, reached via
	// dnsproxyd), so a DNS query carries no reliable app identity: the queries
	// of the selected apps are not taken over by FakeIP, and the shared
	// resolver is deliberately left untouched so that unselected apps never
	// receive a FakeIP address they could not route. Documentation and UI are
	// expected to surface this text for uid scope.
	WarnSharedDNSUID = "仅接管已选应用自身发出的 TCP/UDP，包括普通 DNS。系统共享解析（如 netd）不保证归属；依赖 FakeIP 时请选全局模式。"

	// MangleTable holds the classification chains and every hook of the
	// classic TPROXY mode.
	MangleTable = "mangle"
	// NatTable is touched by hybrid mode only, and by IPv4 only: one REDIRECT
	// rule in the builtin OUTPUT chain. IPv6 NAT is never configured.
	NatTable = "nat"
	// NatHookChain is the builtin nat chain the hybrid redirect hook lives in.
	// Hybrid mode never creates nat user chains: the only nat object is one
	// rule in this builtin chain.
	NatHookChain = "OUTPUT"

	PrefMin = 6800
	PrefMax = 6899
)

// PreDNSUIDs are excluded before DNS takeover: radio/IMS must never be proxied.
var PreDNSUIDs = []string{"1001"}

// PostDNSUIDs are excluded after DNS takeover so system DNS still enters the
// transparent path while other traffic stays direct.
var PostDNSUIDs = []string{"1000", "1010", "1073"}

// MarkCandidates are packet-mark bits that audited Android kernels leave free
// (bit28..30). bit0..27 and bit31 are used by netd, vendors or wakeup.
var MarkCandidates = []string{"0x10000000", "0x20000000", "0x40000000"}

// TableCandidates avoid vendor (60), per-network (1000+ifindex) and system
// tables.
var TableCandidates = []int{7100, 7101, 7102, 7103, 7104, 7105, 7106, 7107, 7108, 7109}

// Reserved v4/v6 exceptions: never proxied, never sysctl-modified.
var (
	Reserved4   = []string{"0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"}
	Reserved6   = []string{"fe80::/10", "ff00::/8"}
	LoopbackDst = map[int]string{4: "127.0.0.0/8", 6: "::1/128"}
	TProxyOnIP  = map[int]string{4: "127.0.0.1", 6: "::1"}
	LocalRoute  = map[int]string{4: "0.0.0.0/0", 6: "::/0"}
)

// ScopeKind is the user intent: off, all, a managed UID list (only those apps
// are taken over) or an exclusion list (every app except those).
type ScopeKind string

// Scope kinds.
const (
	ScopeOff ScopeKind = "off"
	ScopeAll ScopeKind = "all"
	ScopeUID ScopeKind = "uid"
	// ScopeExclude takes over everything except the listed UIDs. It is
	// dispatched by the very same NSB_UID chain as uid scope, only with the
	// rules inverted: each excluded UID returns before the takeover, and the
	// unconditional jump into NSB_OUT sits at the end, so only traffic that was
	// not excluded reaches the classification chain.
	ScopeExclude ScopeKind = "exclude"
)

// Scope is the requested takeover scope.
type Scope struct {
	Kind ScopeKind `json:"kind"`
	UIDs []int     `json:"uids,omitempty"`
}

// NormalizeScope cleans user input: sorted, de-duplicated, "uid" collapses to
// "off" when empty and "exclude" collapses to "all" when empty (excluding
// nobody is the same as taking over everybody). A scope never widens
// implicitly: an empty uid list never becomes "all", and an empty exclusion
// list is only ever the explicit all-apps intent.
func NormalizeScope(s Scope) Scope {
	uids := func() []int {
		seen := map[int]bool{}
		var out []int
		for _, u := range s.UIDs {
			if u <= 0 || seen[u] {
				continue
			}
			seen[u] = true
			out = append(out, u)
		}
		sort.Ints(out)
		return out
	}
	switch s.Kind {
	case ScopeAll:
		return Scope{Kind: ScopeAll}
	case ScopeExclude:
		out := uids()
		if len(out) == 0 {
			return Scope{Kind: ScopeAll}
		}
		return Scope{Kind: ScopeExclude, UIDs: out}
	case ScopeUID:
		out := uids()
		if len(out) == 0 {
			return Scope{Kind: ScopeOff}
		}
		return Scope{Kind: ScopeUID, UIDs: out}
	case ScopeOff:
		return Scope{Kind: ScopeOff}
	}
	return Scope{Kind: ScopeOff}
}

// String renders the scope for logs and state.
func (s Scope) String() string {
	switch s.Kind {
	case ScopeAll:
		return "all"
	case ScopeUID:
		if len(s.UIDs) == 0 {
			return "off"
		}
		return "uid:" + joinUIDs(s.UIDs)
	case ScopeExclude:
		if len(s.UIDs) == 0 {
			return "all"
		}
		return "exclude:" + joinUIDs(s.UIDs)
	}
	return "off"
}

// joinUIDs renders a UID list as a comma-separated string.
func joinUIDs(uids []int) string {
	parts := make([]string, 0, len(uids))
	for _, u := range uids {
		parts = append(parts, strconv.Itoa(u))
	}
	return strings.Join(parts, ",")
}

// dispatchUIDs reports whether the scope is served by the NSB_UID dispatch
// chain (uid scope and exclude scope alike) and returns its UID list.
func (s Scope) dispatchUIDs() ([]int, bool) {
	switch s.Kind {
	case ScopeUID, ScopeExclude:
		if len(s.UIDs) > 0 {
			return s.UIDs, true
		}
	}
	return nil, false
}

// Params describes one committed data plane instance.
type Params struct {
	Mark  string   `json:"mark"`
	Table int      `json:"table"`
	Pref  int      `json:"pref"`
	Port  int      `json:"port"`
	V4    bool     `json:"v4"`
	V6    bool     `json:"v6"`
	Scope Scope    `json:"scope"`
	LAN4  []string `json:"lan4,omitempty"`
	LAN6  []string `json:"lan6,omitempty"`
	// Hybrid selects the mixed data plane: IPv4 TCP is redirected to
	// 127.0.0.1:7892 through one nat OUTPUT rule matched on the connection
	// mark, IPv4 UDP keeps TPROXY 7893, and IPv6 (TCP and UDP) keeps TPROXY
	// 7893 unchanged. It is the mode recorded on the lease; every
	// verification and every teardown path is driven by that record, never by
	// the manager's current configuration.
	Hybrid bool `json:"hybrid,omitempty"`
	// Tether enables the hotspot / USB share takeover: traffic entering through
	// a shared interface (see TetherIfaces) is taken over by a dedicated chain
	// (mangle NSB_TETHER / NSB_TETHER6) instead of the locally generated OUTPUT
	// path. In IPv4 hybrid mode that chain takes UDP only and TCP is redirected
	// by the dedicated nat chain NSB_TETHER_NAT, so every TPROXY rule always
	// names its protocol.
	Tether bool `json:"tether,omitempty"`
	// TetherIfaces are the shared interfaces of the IPv4 chain, TetherIfaces6
	// those of IPv6. They usually hold the same list (the detection is family
	// agnostic); TetherIfaces6 falls back to TetherIfaces when empty. With
	// tether enabled and no interface detected, no chain and no hook is created:
	// that is a valid, safe state that simply waits for the next network event.
	TetherIfaces  []string `json:"tether_ifaces,omitempty"`
	TetherIfaces6 []string `json:"tether_ifaces6,omitempty"`
}

// chainModel is one owned chain together with the exact rules it must contain.
type chainModel struct {
	Chain string
	Rules [][]string
}

// ChainModels returns the owned chains of one family in model order: NSB_PRE,
// NSB_OUT, the NSB_UID dispatch chain in uid/exclude scope and the tether chain
// whenever tether takeover is active for this family. Every read-back and
// teardown path iterates this list, so a chain introduced by the model can
// never be forgotten by one of them.
func ChainModels(p Params, ver int) []chainModel {
	out := []chainModel{
		{Chain: ChainPre, Rules: PreRules(p, ver)},
		{Chain: ChainOut, Rules: OutRules(p, ver)},
	}
	if ManagedUIDs(p) {
		out = append(out, chainModel{Chain: ChainUID, Rules: UIDRules(p)})
	}
	if tetherActive(p, ver) {
		out = append(out, chainModel{Chain: TetherChain(ver), Rules: TetherRules(p, ver)})
	}
	return out
}

// Bin returns the xtables binary name for a family.
func Bin(ver int) string {
	if ver == 4 {
		return "iptables"
	}
	return "ip6tables"
}

// FamilyOf maps "iptables"/"ip6tables" to 4/6.
func FamilyOf(bin string) int {
	if bin == "ip6tables" {
		return 6
	}
	return 4
}

// fakeNet returns the FakeIP prefix as a network.
func fakeNet() *net.IPNet {
	_, n, err := net.ParseCIDR(FakeIP4)
	if err != nil {
		return nil
	}
	return n
}

// overlapsFakeIP reports whether a CIDR contains any FakeIP address. FakeIP
// traffic must stay inside the transparent path, so LAN exceptions can never
// exclude it.
func overlapsFakeIP(cidr string) bool {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	f := fakeNet()
	if f == nil {
		return false
	}
	return n.Contains(f.IP) || f.Contains(n.IP)
}

// markSpec renders the mark/mask pair used on the command line.
func markSpec(mark string) string { return mark + "/" + mark }

// OutRules returns the ordered NSB_OUT rules for one family: the stable base
// rules, the dynamic LAN exception block and the fixed tail, concatenated.
func OutRules(p Params, ver int) [][]string {
	prefix, lan, suffix := outRulesParts(p, ver)
	rules := make([][]string, 0, len(prefix)+len(lan)+len(suffix))
	rules = append(rules, prefix...)
	rules = append(rules, lan...)
	rules = append(rules, suffix...)
	return rules
}

// outRulesParts splits the NSB_OUT model into the stable base rules (sections
// 1-7: loopback, conntrack, core identity, radio and system UIDs, DNS 53,
// reserved ranges), the dynamic per-network LAN exceptions (section 8) and the
// fixed tail (section 9: connmark/mark). Splitting them lets a LAN change be
// applied by rewriting only the middle block, without touching anything else.
//
// In hybrid mode the IPv4 classification stays exactly the same chain with one
// difference: TCP is only tagged with the connection mark and never receives a
// packet mark. That is what keeps the two data paths apart:
//   - the connmark is the evidence the nat OUTPUT REDIRECT rule matches, so a
//     redirected connection is always one this chain classified;
//   - the packet mark is what routes a packet into our local table for TPROXY,
//     so tagging TCP with it would hijack the packet into a path that has no
//     TPROXY rule any more. UDP keeps both marks and the TPROXY path.
//
// Every exception (loopback, core identity, radio/system UIDs, loopback
// destination, reserved ranges, LAN subnets) therefore applies to the hybrid
// TCP path as well, and a connection that is not classified never gets the
// connmark, so nat never redirects it.
func outRulesParts(p Params, ver int) (prefix, lan, suffix [][]string) {
	ms := markSpec(p.Mark)
	// hyb4 is the IPv4 hybrid layout. IPv6 always keeps the classic TPROXY
	// layout: no IPv6 NAT is ever configured.
	hyb4 := ver == 4 && p.Hybrid
	base := make([][]string, 0, 32)
	add := func(args ...string) { base = append(base, args) }

	// 1. Local loopback output and invalid/reply packets are never proxied.
	add("-o", "lo", "-j", "RETURN")
	add("-m", "conntrack", "--ctstate", "INVALID", "-j", "RETURN")
	add("-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "--ctdir", "REPLY", "-j", "RETURN")

	// 2. Core identity: uid 0 AND main gid 17999 jointly excluded, so other
	//    uid-0 processes stay managed.
	add("-m", "owner", "--uid-owner", strconv.Itoa(CoreUID), "--gid-owner", strconv.Itoa(CoreGID), "-j", "RETURN")

	// 3. Radio/IMS before DNS takeover.
	for _, u := range PreDNSUIDs {
		add("-m", "owner", "--uid-owner", u, "-j", "RETURN")
	}

	// 4. Local services (loopback destination) stay untouched.
	//
	// In hybrid mode this rule is also the loop guard of the redirect path: the
	// core's redirect listener lives on 127.0.0.1:7892, and traffic to it must
	// never be classified (and therefore never redirected again).
	//
	// There is deliberately no UID filter here: in uid mode NSB_OUT is only
	// ever reached from NSB_UID, i.e. only by an explicitly selected UID. That
	// keeps every DNS 53 rule below scoped to the selected apps, so the shared
	// system resolver (netd, uid 0) and unselected apps are never captured and
	// can never receive a FakeIP they cannot route.
	add("-d", LoopbackDst[ver], "-j", "RETURN")

	// 5. DNS 53 (TCP and UDP) precedes the LAN and system-UID exceptions so
	//    gateway and system-resolved DNS still enter the proxy path.
	for _, proto := range []string{"tcp", "udp"} {
		add("-p", proto, "--dport", "53", "-m", "conntrack", "--ctstate", "NEW", "-j", "CONNMARK", "--set-xmark", ms)
		if !(hyb4 && proto == "tcp") {
			add("-p", proto, "--dport", "53", "-m", "connmark", "--mark", ms, "-j", "MARK", "--set-xmark", ms)
		}
		add("-p", proto, "--dport", "53", "-j", "RETURN")
	}

	// 6. System identities after DNS: non-DNS traffic stays direct.
	for _, u := range PostDNSUIDs {
		add("-m", "owner", "--uid-owner", u, "-j", "RETURN")
	}

	// 7. Reserved ranges, multicast, link-local and DHCP.
	if ver == 4 {
		for _, n := range Reserved4 {
			add("-d", n, "-j", "RETURN")
		}
		add("-p", "udp", "--dport", "67:68", "-j", "RETURN")
	} else {
		for _, n := range Reserved6 {
			add("-d", n, "-j", "RETURN")
		}
		add("-p", "udp", "--dport", "546:547", "-j", "RETURN")
	}

	// 8. Directly connected LAN subnets only (never whole private space, never
	//    anything overlapping the FakeIP pool).
	nets := p.LAN4
	if ver == 6 {
		nets = p.LAN6
	}
	for _, n := range nets {
		if n == "" || overlapsFakeIP(n) {
			continue
		}
		lan = append(lan, []string{"-d", n, "-j", "RETURN"})
	}

	// 9. New connections are tagged with our own connmark bit; established
	//     connections without it are never captured mid-flight.
	//
	// Legacy layout: one packet-mark rule per protocol-agnostic tail, unchanged
	// since v0.1. Hybrid IPv4: the packet mark is set for UDP only (it feeds the
	// TPROXY route), while TCP is only connmarked so the nat redirect can pick
	// it up — an established TCP connection that was never classified stays
	// untouched, exactly like in the classic mode.
	if hyb4 {
		suffix = append(suffix,
			[]string{"-p", "udp", "-m", "conntrack", "--ctstate", "NEW", "-j", "CONNMARK", "--set-xmark", ms},
			[]string{"-p", "udp", "-m", "connmark", "--mark", ms, "-j", "MARK", "--set-xmark", ms},
			[]string{"-p", "tcp", "-m", "conntrack", "--ctstate", "NEW", "-j", "CONNMARK", "--set-xmark", ms},
		)
		return base, lan, suffix
	}
	suffix = append(suffix,
		[]string{"-m", "conntrack", "--ctstate", "NEW", "-j", "CONNMARK", "--set-xmark", ms},
		[]string{"-m", "connmark", "--mark", ms, "-j", "MARK", "--set-xmark", ms},
	)
	return base, lan, suffix
}

// PreRules returns the NSB_PRE dispatch rules (TPROXY on the shared port). In
// hybrid mode IPv4 only keeps the UDP rule: no IPv4 TCP packet carries the
// tproxy mark any more, and a TCP TPROXY rule would be a claim the data plane
// does not honour. IPv6 keeps both protocols in every mode.
func PreRules(p Params, ver int) [][]string {
	ms := markSpec(p.Mark)
	protos := []string{"tcp", "udp"}
	if ver == 4 && p.Hybrid {
		protos = []string{"udp"}
	}
	var rules [][]string
	for _, proto := range protos {
		rules = append(rules, []string{
			"-p", proto, "-j", "TPROXY",
			"--on-ip", TProxyOnIP[ver],
			"--on-port", strconv.Itoa(p.Port),
			"--tproxy-mark", ms,
		})
	}
	return rules
}

// NatRule is the single nat table object hybrid mode owns: an OUTPUT REDIRECT
// of locally generated IPv4 TCP whose connection carries our connmark bit.
//
// The rule is written so that the connmark write and the connmark read describe
// the very same traffic, and so that neither an old connection nor any foreign
// mark can be captured:
//
//   - The connmark is only ever written by NSB_OUT, and only for a NEW
//     connection whose first packet passed every exception of that chain
//     (loopback output, core identity, radio and system UIDs, loopback
//     destination, reserved ranges, connected LAN subnets, and the selected
//     UIDs in uid scope). mangle OUTPUT runs before nat OUTPUT, so this rule
//     reads the mark of the same packet that was just classified.
//   - `--ctstate NEW` states that explicitly: only the connection's first packet
//     is ever redirected, exactly like netfilter's own nat traversal. An
//     established connection that still carries the bit from an earlier lease or
//     from another mode is never hijacked mid-flight, and a NEW connection of an
//     unselected UID or of the core starts with an empty connmark and therefore
//     never matches.
//   - `! -o lo` is the structural loop guard of the redirect path: whatever the
//     connmark says, traffic already heading to the loopback (in particular the
//     core's own redirect listener on 127.0.0.1:7892) is never redirected again.
//     The listener is bound to 127.0.0.1 only, so this guard is exact.
//   - The mark bit itself is chosen by the preflight so that no foreign rule —
//     in RPDB, in the mangle chains reachable from OUTPUT, or in the nat table —
//     writes it or matches on it: a bit another module uses for its own connmark
//     handover is never reused, because our write would fire its rule and its
//     write would fire ours.
//
// IPv6 never gets a nat rule: ver must be 4, anything else returns nil.
func NatRule(p Params, ver int) []string {
	if ver != 4 || !p.Hybrid {
		return nil
	}
	return []string{
		"-p", "tcp", "-m", "conntrack", "--ctstate", "NEW", "!", "-o", "lo",
		"-m", "connmark", "--mark", markSpec(p.Mark),
		"-j", "REDIRECT", "--to-ports", strconv.Itoa(RedirectPort),
	}
}

// NatHook returns the nat OUTPUT insert command for one family (IPv4 hybrid
// only, empty otherwise).
func NatHook(p Params, ver int) [][]string {
	rule := NatRule(p, ver)
	if rule == nil {
		return nil
	}
	return [][]string{append([]string{"-t", NatTable, "-I", NatHookChain, "1"}, rule...)}
}

// NatHookLine is the literal nat OUTPUT rule expected for hybrid mode.
func NatHookLine(p Params, ver int) string {
	rule := NatRule(p, ver)
	if rule == nil {
		return ""
	}
	return ruleLine(NatHookChain, rule)
}

// ManagedUIDs reports whether p dispatches traffic through the explicit
// per-UID chain NSB_UID: uid scope (only the listed apps) and exclude scope
// (every app except the listed ones) both do. In every other scope the chain
// is never created.
func ManagedUIDs(p Params) bool {
	_, ok := p.Scope.dispatchUIDs()
	return ok
}

// HookTarget is the chain OUTPUT jumps into: NSB_UID in uid and exclude scope
// (the per-UID dispatch chain), NSB_OUT otherwise.
func HookTarget(p Params) string {
	if ManagedUIDs(p) {
		return ChainUID
	}
	return ChainOut
}

// UIDRules returns the NSB_UID dispatch rules for the uid-shaped scopes:
//
//   - uid scope: one positive --uid-owner jump into NSB_OUT per managed UID,
//     then a final RETURN so every other packet leaves the takeover untouched;
//   - exclude scope: one --uid-owner RETURN per excluded UID, then an
//     unconditional jump into NSB_OUT, so exactly the traffic that was not
//     excluded reaches the classification chain.
//
// Both shapes keep one rule per UID, so the scope stays auditable line by line.
// It returns nil outside those scopes (the chain is never created then).
func UIDRules(p Params) [][]string {
	uids, ok := p.Scope.dispatchUIDs()
	if !ok {
		return nil
	}
	rules := make([][]string, 0, len(uids)+1)
	if p.Scope.Kind == ScopeExclude {
		for _, u := range uids {
			rules = append(rules, []string{"-m", "owner", "--uid-owner", strconv.Itoa(u), "-j", "RETURN"})
		}
		// Only traffic that was not excluded reaches the takeover; the mark and
		// therefore the hybrid nat redirect are reasons of NSB_OUT, so an
		// excluded UID never gets a connmark and is never redirected.
		rules = append(rules, []string{"-j", ChainOut})
		return rules
	}
	for _, u := range uids {
		rules = append(rules, []string{"-m", "owner", "--uid-owner", strconv.Itoa(u), "-j", ChainOut})
	}
	rules = append(rules, []string{"-j", "RETURN"})
	return rules
}

// isOwnJumpTarget reports whether a -j target names one of NakedSB's own
// chains. Every jump into one of them has to be a jump this package wrote, so
// it is used by the residue, status and coexistence checks alike.
func isOwnJumpTarget(target string) bool {
	switch target {
	case ChainOut, ChainPre, ChainUID, ChainTether, ChainTether6, ChainTetherNat:
		return true
	}
	return false
}

// TetherChain returns the hotspot / USB share takeover chain of one family.
func TetherChain(ver int) string {
	if ver == 6 {
		return ChainTether6
	}
	return ChainTether
}

// tetherIfacesFor returns the shared interfaces of one family. The detection is
// family agnostic, so the IPv6 list falls back to the IPv4 one when unset.
func tetherIfacesFor(p Params, ver int) []string {
	if ver == 6 && len(p.TetherIfaces6) > 0 {
		return p.TetherIfaces6
	}
	return p.TetherIfaces
}

// tetherActive reports whether p installs the tether takeover in this family:
// tether enabled and at least one shared interface detected. Without an
// interface there is nothing to match, so no chain and no hook is created — the
// state is valid and simply waits for the next network event.
func tetherActive(p Params, ver int) bool {
	return p.Tether && len(tetherIfacesFor(p, ver)) > 0
}

// tetherNatActive reports whether p installs the nat chain of the tether
// takeover (NSB_TETHER_NAT): IPv4 hybrid mode with the share takeover active.
// IPv6 has no nat table on Android and the classic tproxy mode takes tether TCP
// over the mangle TPROXY path, so both never own a nat chain.
func tetherNatActive(p Params) bool {
	return p.Hybrid && tetherActive(p, 4)
}

// tetherProtos returns the protocols the mangle tether chain takes over in this
// family. Every TPROXY rule carries an explicit -p tcp or -p udp: a
// protocol-agnostic TPROXY rule matches packets the kernel cannot hand to a
// socket (ICMP and everything else), and the kernel rejects such a rule with
// EINVAL, so the chain is always per protocol.
//
// IPv4 hybrid mode takes TCP over the nat redirect (NSB_TETHER_NAT), so its
// mangle tether chain keeps UDP only — exactly like NSB_PRE of that mode keeps
// the UDP TPROXY entry only. IPv6 and the classic tproxy mode take both
// protocols over TPROXY.
func tetherProtos(p Params, ver int) []string {
	if ver == 4 && p.Hybrid {
		return []string{"udp"}
	}
	return []string{"tcp", "udp"}
}

// tetherReserved returns the destinations the tether chains never proxy: the
// loopback (a shared client's traffic to our loopback is never ours), the
// reserved ranges (0.0.0.0/8, link-local, multicast, 240.0.0.0/4 which already
// covers 255.255.255.255) and the limited broadcast address, which is named
// explicitly so the intent stays visible in `-S`.
func tetherReserved(ver int) []string {
	if ver == 6 {
		out := make([]string, 0, 1+len(Reserved6))
		out = append(out, LoopbackDst[6])
		return append(out, Reserved6...)
	}
	out := make([]string, 0, 2+len(Reserved4))
	out = append(out, LoopbackDst[4])
	out = append(out, Reserved4...)
	return append(out, "255.255.255.255/32")
}

// tetherLANExceptions returns the directly connected LAN subnets the tether
// takeover never proxies. They are the dynamic block of the tether chain and of
// the hybrid tether nat chain, and they follow the same rule as the NSB_OUT LAN
// exceptions: empty entries are dropped and anything overlapping the FakeIP pool
// can never be excluded.
func tetherLANExceptions(p Params, ver int) []string {
	nets := p.LAN4
	if ver == 6 {
		nets = p.LAN6
	}
	out := make([]string, 0, len(nets))
	for _, n := range nets {
		if n == "" || overlapsFakeIP(n) {
			continue
		}
		out = append(out, n)
	}
	return out
}

// TetherRules returns the rules of the tether chain of one family. The chain
// decides, per shared interface, what a client's traffic on the shared link
// does, in this fixed order:
//
//  1. DNS 53 first, per protocol: a resolver can live on a LAN or link-local
//     address, so DNS must be taken over before any exception rule can return
//     it. DNS is never returned by the exception block below, which is why the
//     rules sit above it.
//  2. DHCP (udp 67:68 on IPv4, udp 546:547 on IPv6) returns: a client's
//     discover/request and the server's answer must never enter the proxy.
//  3. Reserved destinations (loopback, 0.0.0.0/8, link-local, multicast,
//     240.0.0.0/4, limited broadcast on IPv4; loopback, fe80::/10, ff00::/8 on
//     IPv6) return: they are not routable through the proxy.
//  4. Connected LAN subnets that do not overlap the FakeIP pool return.
//  5. Everything else is taken over: TPROXY to the local transparent port with
//     the tproxy mark, so the fwmark routing rule sends it to our socket. IPv4
//     hybrid mode takes only UDP here — TCP goes through the nat redirect of
//     NSB_TETHER_NAT.
//
// Every rule carries the receiving interface, so the whole block is auditable
// interface by interface, and every TPROXY rule names its protocol explicitly.
func TetherRules(p Params, ver int) [][]string {
	if !tetherActive(p, ver) {
		return nil
	}
	port := p.Port
	if port == 0 {
		port = TProxyPort
	}
	ms := markSpec(p.Mark)
	protos := tetherProtos(p, ver)
	ifaces := tetherIfacesFor(p, ver)
	rules := make([][]string, 0, len(ifaces)*12)
	// tproxy renders one takeover rule of an interface: the protocol of a TPROXY
	// rule is never optional.
	tproxy := func(iface, proto string, extra ...string) []string {
		args := make([]string, 0, 12)
		args = append(args, "-i", iface, "-p", proto)
		args = append(args, extra...)
		return append(args,
			"-j", "TPROXY",
			"--on-ip", TProxyOnIP[ver],
			"--on-port", strconv.Itoa(port),
			"--tproxy-mark", ms,
		)
	}
	for _, iface := range ifaces {
		// 1. DNS 53, before every exception.
		for _, proto := range protos {
			rules = append(rules, tproxy(iface, proto, "--dport", "53"))
		}
		// 2. DHCP.
		if ver == 4 {
			rules = append(rules, []string{"-i", iface, "-p", "udp", "--dport", "67:68", "-j", "RETURN"})
		} else {
			rules = append(rules, []string{"-i", iface, "-p", "udp", "--dport", "546:547", "-j", "RETURN"})
		}
		// 3. Reserved destinations, loopback and broadcast included.
		for _, n := range tetherReserved(ver) {
			rules = append(rules, []string{"-i", iface, "-d", n, "-j", "RETURN"})
		}
		// 4. Connected LAN subnets, FakeIP overlap never excluded.
		for _, n := range tetherLANExceptions(p, ver) {
			rules = append(rules, []string{"-i", iface, "-d", n, "-j", "RETURN"})
		}
		// 5. Everything else.
		for _, proto := range protos {
			rules = append(rules, tproxy(iface, proto))
		}
	}
	return rules
}

// TetherNatRules returns the rules of the IPv4 hybrid tether nat chain
// NSB_TETHER_NAT. The nat PREROUTING entries of the shared interfaces jump into
// it for TCP only, so the chain decides the TCP path of a shared client:
//
//  1. DNS 53 is redirected first, exactly like the mangle chain takes DNS first:
//     a resolver on the LAN must not be excluded by the LAN rule below.
//  2. Reserved IPv4 destinations (loopback, 0.0.0.0/8, link-local, multicast,
//     240.0.0.0/4 and the limited broadcast address) return.
//  3. Connected LAN subnets that do not overlap the FakeIP pool return.
//  4. Every remaining TCP connection is redirected to the hybrid redirect port
//     on the loopback, where the core's redirect listener owns it.
//
// It returns nil unless the IPv4 hybrid tether path is active, so IPv6 and the
// classic mode never get a nat chain.
func TetherNatRules(p Params) [][]string {
	if !tetherNatActive(p) {
		return nil
	}
	port := strconv.Itoa(RedirectPort)
	rules := make([][]string, 0, 10)
	// 1. DNS 53 first.
	rules = append(rules, []string{"-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", port})
	// 2. Reserved destinations, loopback and broadcast included.
	for _, n := range tetherReserved(4) {
		rules = append(rules, []string{"-d", n, "-j", "RETURN"})
	}
	// 3. Connected LAN subnets, FakeIP overlap never excluded.
	for _, n := range tetherLANExceptions(p, 4) {
		rules = append(rules, []string{"-d", n, "-j", "RETURN"})
	}
	// 4. Every remaining TCP connection.
	rules = append(rules, []string{"-p", "tcp", "-j", "REDIRECT", "--to-ports", port})
	return rules
}

// HookTetherLines are the literal PREROUTING entries expected for the tether
// takeover: one jump per shared interface into the tether chain.
func HookTetherLines(p Params, ver int) []string {
	if !tetherActive(p, ver) {
		return nil
	}
	chain := TetherChain(ver)
	lines := make([]string, 0, len(tetherIfacesFor(p, ver)))
	for _, iface := range tetherIfacesFor(p, ver) {
		lines = append(lines, fmt.Sprintf("-A PREROUTING -i %s -j %s", iface, chain))
	}
	return lines
}

// HookTether returns the PREROUTING jump commands of the tether takeover, in
// insertion order. They sit next to the loopback hook: both entries coexist and
// match different input interfaces.
func HookTether(p Params, ver int) [][]string {
	if !tetherActive(p, ver) {
		return nil
	}
	chain := TetherChain(ver)
	var cmds [][]string
	for _, iface := range tetherIfacesFor(p, ver) {
		cmds = append(cmds, []string{"-t", MangleTable, "-I", "PREROUTING", "1", "-i", iface, "-j", chain})
	}
	return cmds
}

// HookTetherNatLines are the literal nat PREROUTING entries expected for the
// IPv4 hybrid tether path: one TCP jump per shared interface into
// NSB_TETHER_NAT. The protocol is part of the entry, so the mangle chain keeps
// every UDP packet and the nat chain only ever sees TCP.
func HookTetherNatLines(p Params) []string {
	if !tetherNatActive(p) {
		return nil
	}
	lines := make([]string, 0, len(p.TetherIfaces))
	for _, iface := range tetherIfacesFor(p, 4) {
		lines = append(lines, fmt.Sprintf("-A PREROUTING -i %s -p tcp -j %s", iface, ChainTetherNat))
	}
	return lines
}

// HookTetherNat returns the nat PREROUTING jump commands of the IPv4 hybrid
// tether path, in insertion order.
func HookTetherNat(p Params) [][]string {
	if !tetherNatActive(p) {
		return nil
	}
	var cmds [][]string
	for _, iface := range tetherIfacesFor(p, 4) {
		cmds = append(cmds, []string{"-t", NatTable, "-I", "PREROUTING", "1", "-i", iface, "-p", "tcp", "-j", ChainTetherNat})
	}
	return cmds
}

// HookOut returns the OUTPUT jump commands for one family, in insertion order.
// The second Insert places udp above tcp, matching the v0.1 layout.
func HookOut(p Params, ver int) [][]string {
	target := HookTarget(p)
	return [][]string{
		{"-t", "mangle", "-I", "OUTPUT", "1", "-p", "tcp", "-j", target},
		{"-t", "mangle", "-I", "OUTPUT", "1", "-p", "udp", "-j", target},
	}
}

// HookPre returns the PREROUTING jump command (lo + our own mark only).
func HookPre(p Params, ver int) [][]string {
	return [][]string{
		{"-t", "mangle", "-I", "PREROUTING", "1", "-i", "lo", "-m", "mark", "--mark", markSpec(p.Mark), "-j", ChainPre},
	}
}

// HookOutLines are the literal rules expected in OUTPUT.
func HookOutLines(p Params) []string {
	target := HookTarget(p)
	return []string{
		fmt.Sprintf("-A OUTPUT -p tcp -j %s", target),
		fmt.Sprintf("-A OUTPUT -p udp -j %s", target),
	}
}

// HookPreLine is the literal rule expected in PREROUTING.
func HookPreLine(p Params) string {
	return fmt.Sprintf("-A PREROUTING -i lo -m mark --mark %s -j %s", markSpec(p.Mark), ChainPre)
}

// Tether interface policy. A shared interface is recognised by its name prefix:
// Android's hotspot / USB tethering interfaces and their vendor variants. The
// management interfaces are excluded even when a prefix would match, so a
// wrongly named station or cellular interface can never be taken over.
var (
	tetherIfacePrefixes     = []string{"ap", "swlan", "rndis", "ncm", "usb"}
	managementIfacePrefixes = []string{"lo", "wlan", "rmnet", "eth"}
)

// FilterTetherIfaces selects the shared interfaces from the interface names of
// a link list: de-duplicated, sorted and never empty-filled. Loopback, Wi-Fi
// station, cellular and ethernet management interfaces are never selected.
func FilterTetherIfaces(names []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, name := range names {
		if !validIfaceName(name) || seen[name] {
			continue
		}
		if hasIfacePrefix(name, managementIfacePrefixes) {
			continue
		}
		if !hasIfacePrefix(name, tetherIfacePrefixes) {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	sortStrings(out)
	return out
}

// hasIfacePrefix reports whether a name starts with one of the prefixes.
func hasIfacePrefix(name string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// validIfaceName reports whether a string can be an interface name on the
// command line: no whitespace, no path separators, no shell metacharacters and
// no relative path segments. Anything else is refused instead of quoted.
func validIfaceName(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	if name == "." || name == ".." || strings.Contains(name, "..") {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '-' || r == '.':
		default:
			return false
		}
	}
	return true
}
