package netrules

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// v0.3.0 helpers: exclude scope and the hotspot / USB share takeover
// ---------------------------------------------------------------------------

// linkLine renders one `ip -o link show` line for an interface.
func linkLine(idx int, name string) string {
	return fmt.Sprintf("%d: %s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000\\    link/ether 02:00:00:00:00:%02x brd ff:ff:ff:ff:ff:ff\n", idx, name, idx)
}

// sharedIfaces is the interface list a phone with an active hotspot and a
// connected USB client models: it carries every management interface the
// detection must reject and one interface per accepted prefix.
var sharedIfaces = []string{"ap0", "ncm0", "rndis0", "swlan0", "usb0"}

// linkListWithShare renders a link listing with hotspot/USB share interfaces and
// the management interfaces around them.
func linkListWithShare() string {
	out := linkLine(1, "lo") + linkLine(2, "wlan0") + linkLine(3, "rmnet_data0") +
		linkLine(4, "eth0") + linkLine(5, "eth1@if7") + linkLine(6, "dummy0") +
		linkLine(7, "ifb0") + linkLine(8, "wlan1") + linkLine(9, "rmnet1")
	idx := 10
	for _, name := range sharedIfaces {
		out += linkLine(idx, name)
		idx++
	}
	return out
}

// newTetherManager wires a Manager with the share takeover enabled (and
// optionally hybrid mode) against the fake system.
func newTetherManager(t *testing.T, f *fakeSystem, hybrid bool) (*Manager, string) {
	t.Helper()
	root := procRoot(t, true)
	if hybrid {
		root = procRootHybrid(t)
	}
	lease := filepath.Join(t.TempDir(), "netrules-lease.json")
	m := New(Options{
		Exec: f, LeasePath: lease, ProcRoot: root,
		CorePID:   func() int { return fakeCorePID },
		CoreStart: func() uint64 { return fakeCoreTicks },
		Hybrid:    hybrid,
		Tether:    true,
	})
	return m, lease
}

// ownChainsOf lists the NakedSB user chains of one family in the fake system.
func ownChainsOf(f *fakeSystem, ver int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for c := range f.chains[ver] {
		if strings.HasPrefix(c, OwnChainPrefix) {
			out = append(out, c)
		}
	}
	sortStrings(out)
	return out
}

// chainOf returns a copy of one chain of the fake system.
func chainOf(f *fakeSystem, ver int, chain string) [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	rules := f.chains[ver][chain]
	out := make([][]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, append([]string{}, r...))
	}
	return out
}

// hookLines returns the rendered rules of one builtin chain.
func hookLines(f *fakeSystem, ver int, chain string) []string {
	var out []string
	for _, r := range chainOf(f, ver, chain) {
		out = append(out, strings.Join(r, " "))
	}
	return out
}

// natChainOf returns a copy of one chain of the IPv4 nat table.
func natChainOf(f *fakeSystem, chain string) [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	rules := f.nat[chain]
	out := make([][]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, append([]string{}, r...))
	}
	return out
}

// natHookLines returns the rendered rules of one builtin nat chain.
func natHookLines(f *fakeSystem, chain string) []string {
	var out []string
	for _, r := range natChainOf(f, chain) {
		out = append(out, strings.Join(r, " "))
	}
	return out
}

// natOwnChainsOf lists the NakedSB user chains of the nat table.
func natOwnChainsOf(f *fakeSystem) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for c := range f.nat {
		if strings.HasPrefix(c, OwnChainPrefix) {
			out = append(out, c)
		}
	}
	sortStrings(out)
	return out
}

// noOwnResidue asserts that neither family holds a NakedSB chain, a jump into
// one or an RPDB rule / routing table entry of ours.
func noOwnResidue(t *testing.T, m *Manager, f *fakeSystem) {
	t.Helper()
	for _, ver := range []int{4, 6} {
		if own := ownChainsOf(f, ver); len(own) > 0 {
			t.Fatalf("v%d 残留自有链: %v", ver, own)
		}
		for _, hook := range []string{"OUTPUT", "PREROUTING"} {
			for _, line := range hookLines(f, ver, hook) {
				if strings.Contains(line, "NSB_") {
					t.Fatalf("v%d %s 残留跳转: %s", ver, hook, line)
				}
			}
		}
	}
	if own := natOwnChainsOf(f); len(own) > 0 {
		t.Fatalf("iptables nat 残留自有链: %v", own)
	}
	for _, hook := range []string{"PREROUTING", "OUTPUT", "POSTROUTING"} {
		for _, line := range natHookLines(f, hook) {
			if strings.Contains(line, "NSB_") {
				t.Fatalf("iptables nat %s 残留跳转: %s", hook, line)
			}
			if natRuleTargetsRedirectPort(strings.Fields(line)) {
				t.Fatalf("iptables nat %s 残留重定向规则: %s", hook, line)
			}
		}
	}
	residue, err := m.residueCheck(ctx())
	if err != nil {
		t.Fatalf("残留检查失败: %v", err)
	}
	if len(residue) > 0 {
		t.Fatalf("残留检查报告残留对象: %v", residue)
	}
}

// ---------------------------------------------------------------------------
// Pure model tests
// ---------------------------------------------------------------------------

// The exclude scope is dispatched by the very same NSB_UID chain as uid scope,
// with inverted rules: every excluded UID returns first, the takeover covers
// the rest.
func TestNormalizeScopeExclude(t *testing.T) {
	if s := NormalizeScope(Scope{Kind: ScopeExclude}); s.Kind != ScopeAll {
		t.Fatalf("空排除列表应等于全部接管: %+v", s)
	}
	if s := NormalizeScope(Scope{Kind: ScopeExclude, UIDs: []int{0, -1}}); s.Kind != ScopeAll {
		t.Fatalf("仅含非法 UID 的排除列表应等于全部接管: %+v", s)
	}
	s := NormalizeScope(Scope{Kind: ScopeExclude, UIDs: []int{10002, 10001, 10002, 0}})
	if s.Kind != ScopeExclude || len(s.UIDs) != 2 || s.UIDs[0] != 10001 || s.UIDs[1] != 10002 {
		t.Fatalf("排除列表应去重排序: %+v", s)
	}
	if s.String() != "exclude:10001,10002" {
		t.Fatalf("排除范围文本不符: %q", s.String())
	}
	// The uid scope keeps its own collapse rule: an empty list is off, never all.
	if got := NormalizeScope(Scope{Kind: ScopeUID}); got.Kind != ScopeOff {
		t.Fatalf("空 uid 列表仍应退化为 off: %+v", got)
	}
	if got := NormalizeScope(Scope{Kind: "nonsense", UIDs: []int{10001}}); got.Kind != ScopeOff {
		t.Fatalf("未知范围应退化为 off: %+v", got)
	}
}

func TestExcludeUIDDispatchModel(t *testing.T) {
	p := Params{Mark: "0x10000000", Table: 7100, Pref: PrefMin, Port: TProxyPort,
		V4: true, V6: true, Scope: Scope{Kind: ScopeExclude, UIDs: []int{10001, 10002}}}
	if !ManagedUIDs(p) {
		t.Fatal("排除模式必须使用 NSB_UID 调度链")
	}
	if HookTarget(p) != ChainUID {
		t.Fatalf("排除模式 OUTPUT 必须跳 NSB_UID，实际 %s", HookTarget(p))
	}
	want := [][]string{
		{"-m", "owner", "--uid-owner", "10001", "-j", "RETURN"},
		{"-m", "owner", "--uid-owner", "10002", "-j", "RETURN"},
		{"-j", ChainOut},
	}
	got := UIDRules(p)
	if !equalRules(got, want) {
		t.Fatalf("排除模式 NSB_UID 规则不符:\n got=%v\nwant=%v", got, want)
	}
	// uid scope keeps the positive dispatch and the final RETURN unchanged.
	uidScope := p
	uidScope.Scope = Scope{Kind: ScopeUID, UIDs: []int{10001, 10002}}
	wantUID := [][]string{
		{"-m", "owner", "--uid-owner", "10001", "-j", ChainOut},
		{"-m", "owner", "--uid-owner", "10002", "-j", ChainOut},
		{"-j", "RETURN"},
	}
	if !equalRules(UIDRules(uidScope), wantUID) {
		t.Fatalf("uid 模式的 NSB_UID 规则被改动: %v", UIDRules(uidScope))
	}
	// Every model list carries NSB_UID in exclude scope, for both families, and
	// no tether chain while tether takeover is off.
	for _, ver := range []int{4, 6} {
		names := []string{}
		for _, c := range ChainModels(p, ver) {
			names = append(names, c.Chain)
		}
		if strings.Join(names, ",") != ChainPre+","+ChainOut+","+ChainUID {
			t.Fatalf("v%d 模型链列表不符: %v", ver, names)
		}
	}
	// NSB_OUT itself is untouched by the scope: no negated owner rule anywhere.
	for _, ver := range []int{4, 6} {
		for _, r := range OutRules(p, ver) {
			if isNegatedUIDRule(r) {
				t.Fatalf("v%d NSB_OUT 不得出现否定式 UID 规则: %v", ver, r)
			}
		}
	}
	// Tether rules and hooks: per shared interface a fixed block — DNS 53 first,
	// then the DHCP / reserved / LAN exceptions, then the protocol-explicit
	// TPROXY rules — with one PREROUTING entry per interface.
	tp := p
	tp.Tether = true
	tp.TetherIfaces = []string{"ap0", "usb0"}
	if !tetherActive(tp, 4) || !tetherActive(tp, 6) {
		t.Fatal("共享接口存在时两族都应生成共享接管链")
	}
	for _, ver := range []int{4, 6} {
		rules := TetherRules(tp, ver)
		if len(rules) != 2*tetherBlockLen(ver, 0) {
			t.Fatalf("v%d 共享接管规则数应为每接口固定块: %v", ver, rules)
		}
		for i, iface := range []string{"ap0", "usb0"} {
			block := tetherBlock(iface, ver, nil, nil)
			if !equalRules(rules[i*len(block):(i+1)*len(block)], block) {
				t.Fatalf("v%d 接口 %s 的共享接管块不符:\n got=%v\nwant=%v", ver, iface,
					rules[i*len(block):(i+1)*len(block)], block)
			}
		}
		lines := HookTetherLines(tp, ver)
		if len(lines) != 2 || lines[0] != "-A PREROUTING -i ap0 -j "+TetherChain(ver) ||
			lines[1] != "-A PREROUTING -i usb0 -j "+TetherChain(ver) {
			t.Fatalf("v%d 共享接管 PREROUTING 入口不符: %v", ver, lines)
		}
		found := false
		for _, c := range ChainModels(tp, ver) {
			if c.Chain == TetherChain(ver) && equalRules(c.Rules, rules) {
				found = true
			}
		}
		if !found {
			t.Fatalf("v%d 模型链列表缺少共享接管链", ver)
		}
		// No TPROXY rule may ever be protocol agnostic: the kernel refuses it
		// with EINVAL.
		for _, r := range rules {
			if jumpTarget(r) != "TPROXY" {
				continue
			}
			if !hasProtoMatch(r) {
				t.Fatalf("v%d 共享接管链的 TPROXY 规则必须显式指定协议: %v", ver, r)
			}
		}
	}
	// Mixed mode: IPv4 keeps only the UDP TPROXY entry in NSB_PRE, its tether
	// chain keeps UDP only and the TCP path moves to the nat chain
	// NSB_TETHER_NAT, while IPv6 keeps both protocols on TPROXY.
	hp := tp
	hp.Hybrid = true
	if len(PreRules(hp, 4)) != 1 || len(PreRules(hp, 6)) != 2 {
		t.Fatalf("混合模式 NSB_PRE 规则数不符: v4=%d v6=%d", len(PreRules(hp, 4)), len(PreRules(hp, 6)))
	}
	if NatRule(hp, 4) == nil || NatRule(hp, 6) != nil {
		t.Fatal("混合模式 nat 规则只应存在于 IPv4")
	}
	for _, r := range TetherRules(hp, 4) {
		if jumpTarget(r) == "TPROXY" {
			if !hasProtoMatch(r) || !containsToken(r, "udp") {
				t.Fatalf("混合模式 v4 共享接管链只能有 UDP TPROXY: %v", r)
			}
		}
	}
	if !equalRules(TetherRules(hp, 6), TetherRules(tp, 6)) {
		t.Fatalf("混合模式 v6 共享接管链应保持 TCP+UDP TPROXY: %v", TetherRules(hp, 6))
	}
	if !tetherNatActive(hp) || tetherNatActive(tp) {
		t.Fatal("共享接管 nat 链只应存在于 IPv4 混合模式")
	}
	natLines := HookTetherNatLines(hp)
	if len(natLines) != 2 || natLines[0] != "-A PREROUTING -i ap0 -p tcp -j "+ChainTetherNat ||
		natLines[1] != "-A PREROUTING -i usb0 -p tcp -j "+ChainTetherNat {
		t.Fatalf("共享接管 nat PREROUTING 入口不符: %v", natLines)
	}
	// Tether disabled: no chain, no rules, no hooks, whatever the interface list.
	off := tp
	off.Tether = false
	if tetherActive(off, 4) || tetherActive(off, 6) || TetherRules(off, 4) != nil || len(HookTether(off, 4)) != 0 {
		t.Fatal("未开启共享接管时不得生成任何共享接管对象")
	}
	if TetherNatRules(off) != nil || len(HookTetherNat(off)) != 0 {
		t.Fatal("未开启共享接管时不得生成共享接管 nat 对象")
	}
	// Enabled but without an interface: nothing at all.
	empty := p
	empty.Tether = true
	if tetherActive(empty, 4) || tetherActive(empty, 6) || TetherRules(empty, 4) != nil {
		t.Fatal("没有共享接口时不得生成共享接管对象")
	}
	if tetherNatActive(empty) || TetherNatRules(empty) != nil {
		t.Fatal("没有共享接口时不得生成共享接管 nat 对象")
	}
}

// hasProtoMatch reports whether a rule names its protocol explicitly (-p tcp /
// -p udp). A TPROXY rule without one is refused by the kernel with EINVAL.
func hasProtoMatch(rule []string) bool {
	for i := 0; i+1 < len(rule); i++ {
		if rule[i] == "-p" && (rule[i+1] == "tcp" || rule[i+1] == "udp") {
			return true
		}
	}
	return false
}

// containsToken reports whether a rule carries a token.
func containsToken(rule []string, tok string) bool {
	for _, t := range rule {
		if t == tok {
			return true
		}
	}
	return false
}

// tetherBlockLen is the number of rules one interface block of the tether chain
// holds for a family with lanCount connected LAN subnets.
func tetherBlockLen(ver, lanCount int) int {
	if ver == 4 {
		// DNS 53 per protocol + DHCP + reserved (loopback, 0.0.0.0/8,
		// 169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4, 255.255.255.255/32) + the
		// LAN block + the two takeover rules.
		return 2 + 1 + 6 + lanCount + 2
	}
	// IPv6: DNS 53 per protocol, DHCPv6, loopback + Reserved6, the LAN block and
	// the two takeover rules.
	return 2 + 1 + 3 + lanCount + 2
}

// tetherBlock renders the expected rule block of one interface of the tether
// chain of a lease without connected subnets (lan4/lan6 empty).
func tetherBlock(iface string, ver int, lan4, lan6 []string) [][]string {
	return tetherBlockFor(Params{Mark: "0x10000000", Port: TProxyPort, V4: true, V6: true, LAN4: lan4, LAN6: lan6}, iface, ver)
}

// tetherBlockFor renders the expected block of one interface from explicit
// parameters, so the test spells out every rule instead of repeating the model.
func tetherBlockFor(p Params, iface string, ver int) [][]string {
	onIP := TProxyOnIP[ver]
	ms := markSpec(p.Mark)
	port := p.Port
	if port == 0 {
		port = TProxyPort
	}
	tproxy := func(proto string, extra ...string) []string {
		r := []string{"-i", iface, "-p", proto}
		r = append(r, extra...)
		return append(r, "-j", "TPROXY", "--on-ip", onIP, "--on-port", strconv.Itoa(port), "--tproxy-mark", ms)
	}
	var out [][]string
	for _, proto := range []string{"tcp", "udp"} {
		out = append(out, tproxy(proto, "--dport", "53"))
	}
	if ver == 4 {
		out = append(out, []string{"-i", iface, "-p", "udp", "--dport", "67:68", "-j", "RETURN"})
		for _, n := range []string{"127.0.0.0/8", "0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32"} {
			out = append(out, []string{"-i", iface, "-d", n, "-j", "RETURN"})
		}
		for _, n := range p.LAN4 {
			out = append(out, []string{"-i", iface, "-d", n, "-j", "RETURN"})
		}
	} else {
		out = append(out, []string{"-i", iface, "-p", "udp", "--dport", "546:547", "-j", "RETURN"})
		for _, n := range []string{"::1/128", "fe80::/10", "ff00::/8"} {
			out = append(out, []string{"-i", iface, "-d", n, "-j", "RETURN"})
		}
		for _, n := range p.LAN6 {
			out = append(out, []string{"-i", iface, "-d", n, "-j", "RETURN"})
		}
	}
	for _, proto := range []string{"tcp", "udp"} {
		out = append(out, tproxy(proto))
	}
	return out
}

// The interface detection accepts the share prefixes and never a management
// interface, whatever their order in the listing.
func TestTetherInterfaceDetection(t *testing.T) {
	names := ParseLinkShow(linkListWithShare())
	want := []string{"ap0", "ncm0", "rndis0", "swlan0", "usb0"}
	got := FilterTetherIfaces(names)
	if !equalStrings(got, want) {
		t.Fatalf("共享接口识别不符: got=%v want=%v", got, want)
	}
	// Management interfaces are rejected even when a share prefix would match
	// something similar, and unknown names never match.
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"management only", []string{"lo", "wlan0", "wlan1", "rmnet0", "rmnet_data0", "eth0", "eth1"}, nil},
		{"share only", []string{"ap0", "ap1", "swlan0", "rndis0", "ncm0", "usb0", "usb1"}, []string{"ap0", "ap1", "ncm0", "rndis0", "swlan0", "usb0", "usb1"}},
		{"unrelated", []string{"dummy0", "ifb0", "tun0", "wg0", "br0", "sit0", "p2p0", "nan0"}, nil},
		{"duplicates", []string{"ap0", "ap0", "usb0"}, []string{"ap0", "usb0"}},
		{"invalid names", []string{"", "a b", "ap/0", "ap..0", "../ap0", "ap-very-long-interface-name"}, nil},
	}
	for _, tc := range cases {
		if got := FilterTetherIfaces(tc.in); !equalStrings(got, tc.want) {
			t.Errorf("%s: got=%v want=%v", tc.name, got, tc.want)
		}
	}
	// The parser drops the "@peer" suffix of a veth style link and skips junk.
	out := "1: lo: <LOOPBACK> mtu 65536\n6: eth1@if7: <BROADCAST> mtu 1500\nnot a link line\n9: ap0: <BROADCAST>\n"
	if got := ParseLinkShow(out); !equalStrings(got, []string{"lo", "eth1", "ap0"}) {
		t.Fatalf("link 列表解析不符: %v", got)
	}
	if got := ParseLinkShow(""); got != nil {
		t.Fatalf("空 link 列表应返回空: %v", got)
	}
}

// ---------------------------------------------------------------------------
// Exclude scope: Apply / Status / Remove
// ---------------------------------------------------------------------------

// Scenario: exclude scope on a dual-stack classic data plane. Both families get
// the NSB_UID dispatch chain with one RETURN per excluded UID and the takeover
// jump last, OUTPUT enters it, and the whole thing is verified and removed
// without residue.
func TestExcludeApplyStatusRemoveDualStack(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	scope := Scope{Kind: ScopeExclude, UIDs: []int{10002, 10001}}
	if err := m.Apply(ctx(), scope); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, err := LoadLease(lease)
	if err != nil || l == nil {
		t.Fatalf("租约缺失: %v", err)
	}
	if l.Scope.Kind != ScopeExclude || len(l.Scope.UIDs) != 2 {
		t.Fatalf("租约范围不符: %s", l.Scope)
	}
	if l.Tether || len(l.TetherIfaces) != 0 {
		t.Fatalf("未开启共享接管的租约不得记录共享字段: %s", l.Describe())
	}
	if !l.Owns("4UID") || !l.Owns("6UID") {
		t.Fatalf("排除模式两族都必须记录 NSB_UID 所有权: %v", l.Owned)
	}
	for _, ver := range []int{4, 6} {
		uidRules := chainOf(f, ver, ChainUID)
		if len(uidRules) != 3 {
			t.Fatalf("v%d NSB_UID 应为 2 条排除 + 1 条末尾接管，实际 %d: %v", ver, len(uidRules), uidRules)
		}
		for i, uid := range []string{"10001", "10002"} {
			line := strings.Join(uidRules[i], " ")
			if line != "-m owner --uid-owner "+uid+" -j RETURN" {
				t.Errorf("v%d NSB_UID 第 %d 条应为排除 %s 的 RETURN: %s", ver, i+1, uid, line)
			}
		}
		if strings.Join(uidRules[2], " ") != "-j "+ChainOut {
			t.Errorf("v%d NSB_UID 末尾必须是无条件跳入 %s: %v", ver, ChainOut, uidRules[2])
		}
		// OUTPUT only ever enters the dispatch chain, and NSB_OUT carries no
		// negated owner rule (that shape is retired for every scope).
		for _, r := range chainOf(f, ver, "OUTPUT") {
			if jumpTarget(r) != ChainUID {
				t.Errorf("v%d 排除模式下 OUTPUT 只能跳 %s: %v", ver, ChainUID, r)
			}
		}
		for _, r := range chainOf(f, ver, ChainOut) {
			if isNegatedUIDRule(r) {
				t.Errorf("v%d NSB_OUT 不得出现否定式 UID 规则: %v", ver, r)
			}
		}
		if !mangleHasLine(&Mangle{Chains: map[string][][]string{"PREROUTING": chainOf(f, ver, "PREROUTING")}},
			"PREROUTING", HookPreLine(l.Params())) {
			t.Errorf("v%d 缺少 PREROUTING 跳转", ver)
		}
	}
	// The excluded UIDs get no connmark in either mode: NSB_OUT is only reached
	// through the unconditional jump at the end of NSB_UID, which an excluded
	// UID never reaches.
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.Up() || st.Scope != "exclude:10001,10002" {
		t.Fatalf("状态不符: %s scope=%s detail=%v", st.State, st.Scope, st.Detail)
	}
	if !st.V4.OK() || !st.V6.OK() {
		t.Fatalf("两族核验都应通过: v4=%+v v6=%+v", st.V4, st.V6)
	}
	if len(st.Warnings) != 0 {
		t.Fatalf("排除模式不应带分应用共享 DNS 警告: %v", st.Warnings)
	}
	// A changed exclusion list rebuilds the dispatch chain.
	if err := m.Apply(ctx(), Scope{Kind: ScopeExclude, UIDs: []int{10001}}); err != nil {
		t.Fatalf("排除列表变化 Apply: %v", err)
	}
	for _, ver := range []int{4, 6} {
		uidRules := chainOf(f, ver, ChainUID)
		if len(uidRules) != 2 || strings.Join(uidRules[0], " ") != "-m owner --uid-owner 10001 -j RETURN" ||
			strings.Join(uidRules[1], " ") != "-j "+ChainOut {
			t.Fatalf("v%d 排除列表更新后 NSB_UID 不符: %v", ver, uidRules)
		}
	}
	st, _ = m.Status(ctx())
	if !st.Up() || st.Scope != "exclude:10001" {
		t.Fatalf("排除列表更新后状态不符: %s scope=%s detail=%v", st.State, st.Scope, st.Detail)
	}
	// An empty exclusion list collapses to all: the dispatch chain disappears.
	if err := m.Apply(ctx(), Scope{Kind: ScopeExclude}); err != nil {
		t.Fatalf("空排除列表 Apply: %v", err)
	}
	l2, _ := LoadLease(lease)
	if l2.Scope.Kind != ScopeAll || len(l2.Scope.UIDs) != 0 {
		t.Fatalf("空排除列表应等于全部接管: %s", l2.Scope)
	}
	for _, ver := range []int{4, 6} {
		if own := ownChainsOf(f, ver); strings.Contains(strings.Join(own, ","), ChainUID) {
			t.Fatalf("v%d 全部接管后不应保留 %s: %v", ver, ChainUID, own)
		}
	}
	st, _ = m.Status(ctx())
	if !st.Up() || st.Scope != "all" {
		t.Fatalf("全部接管后状态不符: %s scope=%s detail=%v", st.State, st.Scope, st.Detail)
	}
	// Back to exclude, then a complete teardown leaves zero residue.
	if err := m.Apply(ctx(), Scope{Kind: ScopeExclude, UIDs: []int{10001, 10003}}); err != nil {
		t.Fatalf("回到排除模式 Apply: %v", err)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if l3, err := LoadLease(lease); err != nil || l3 != nil {
		t.Fatalf("撤销后不应保留租约: %v %v", l3, err)
	}
	noOwnResidue(t, m, f)
	st, _ = m.Status(ctx())
	if st.State != "down" {
		t.Fatalf("撤销后状态应为 down，实际 %s", st.State)
	}
}

// Scenario: exclude scope on the hybrid data plane. The connmark handover is
// what the nat redirect matches, so an excluded UID — which never reaches
// NSB_OUT — receives neither the mark nor the redirect.
func TestExcludeHybridDataPlane(t *testing.T) {
	f := newFake()
	m, lease := newHybridManager(t, f)
	if err := m.Apply(ctx(), Scope{Kind: ScopeExclude, UIDs: []int{10001, 10002}}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, _ := LoadLease(lease)
	if l == nil || !l.Hybrid || l.Scope.Kind != ScopeExclude {
		t.Fatalf("租约应为混合模式 + 排除范围: %v", l)
	}
	// IPv4: NSB_PRE keeps the UDP TPROXY rule only, NSB_UID is the exclude
	// dispatch chain, and the nat redirect hook exists exactly once.
	if pre := chainOf(f, 4, ChainPre); len(pre) != 1 || !strings.Contains(strings.Join(pre[0], " "), "-p udp") {
		t.Fatalf("混合模式 v4 NSB_PRE 只应有 UDP TPROXY: %v", pre)
	}
	if pre := chainOf(f, 6, ChainPre); len(pre) != 2 {
		t.Fatalf("混合模式 v6 NSB_PRE 应保持 TCP/UDP TPROXY: %v", pre)
	}
	uidRules := chainOf(f, 4, ChainUID)
	if len(uidRules) != 3 || strings.Join(uidRules[2], " ") != "-j "+ChainOut {
		t.Fatalf("混合模式排除 NSB_UID 不符: %v", uidRules)
	}
	nat := f.nat[NatHookChain]
	count := 0
	for _, r := range nat {
		if natRuleTargetsRedirectPort(r) {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("混合模式应只有一条 nat 重定向规则，实际 %d: %v", count, nat)
	}
	if len(f.nat) == 0 {
		t.Fatal("nat 表不应为空")
	}
	if _, ok := f.nat[ChainUID]; ok {
		t.Fatal("nat 表不得出现自有链")
	}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() || st.Scope != "exclude:10001,10002" || !st.V4.Nat {
		t.Fatalf("混合 + 排除状态不符: %s scope=%s v4=%+v detail=%v", st.State, st.Scope, st.V4, st.Detail)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	noOwnResidue(t, m, f)
	for _, r := range f.nat[NatHookChain] {
		if natRuleTargetsRedirectPort(r) {
			t.Fatalf("撤销后 nat 表仍有重定向规则: %v", r)
		}
	}
	st, _ = m.Status(ctx())
	if st.State != "down" {
		t.Fatalf("撤销后状态应为 down，实际 %s", st.State)
	}
}

// Scenario: a uid-scope lease is fully replaced by an exclude-scope one and
// back; the dispatch chain content follows the scope, never a leftover shape.
func TestExcludeSwitchFromUIDScope(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001, 10002}}); err != nil {
		t.Fatalf("uid Apply: %v", err)
	}
	if err := m.Apply(ctx(), Scope{Kind: ScopeExclude, UIDs: []int{10001}}); err != nil {
		t.Fatalf("exclude Apply: %v", err)
	}
	l, _ := LoadLease(lease)
	if l.Scope.Kind != ScopeExclude {
		t.Fatalf("租约范围应为 exclude: %s", l.Scope)
	}
	writes := f.writeCommands()
	firstNew, lastDelete := -1, -1
	for i, c := range writes {
		if strings.Contains(c, "-N "+ChainOut) {
			firstNew = i
		}
		if strings.Contains(c, "-X "+ChainOut) {
			lastDelete = i
		}
	}
	if firstNew < 0 || lastDelete < 0 || lastDelete > firstNew {
		t.Errorf("范围切换必须先撤销旧租约: firstNew=%d lastDelete=%d", firstNew, lastDelete)
	}
	for _, ver := range []int{4, 6} {
		rules := chainOf(f, ver, ChainUID)
		if len(rules) != 2 || strings.Join(rules[0], " ") != "-m owner --uid-owner 10001 -j RETURN" ||
			strings.Join(rules[1], " ") != "-j "+ChainOut {
			t.Fatalf("v%d 切换后 NSB_UID 应为排除形状: %v", ver, rules)
		}
	}
	st, _ := m.Status(ctx())
	if !st.Up() || st.Scope != "exclude:10001" {
		t.Fatalf("切换后状态不符: %s scope=%s detail=%v", st.State, st.Scope, st.Detail)
	}
	// An externally edited dispatch chain is detected as damage.
	f.chains[4][ChainUID] = append(f.chains[4][ChainUID], []string{"-j", "ACCEPT"})
	st, _ = m.Status(ctx())
	if st.Up() || st.V4.Rules || st.V4.Problem != ProblemDamaged {
		t.Fatalf("排除调度链被改动时应报损坏: %s v4=%+v", st.State, st.V4)
	}
}

// An NSB_UID chain without a lease is an unowned residue: it is reported and
// never silently deleted.
func TestExcludeResidueWithoutLease(t *testing.T) {
	f := newFake()
	f.chains[4][ChainUID] = [][]string{
		{"-m", "owner", "--uid-owner", "10001", "-j", "RETURN"},
		{"-j", ChainOut},
	}
	f.chains[4]["OUTPUT"] = append(f.chains[4]["OUTPUT"], []string{"-p", "tcp", "-j", ChainUID})
	m, _ := newTestManager(t, f, true)
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "orphan" || st.Problem != ProblemConflict {
		t.Fatalf("无租约的 NSB_UID 应报 orphan/conflict，实际 %s/%s", st.State, st.Problem)
	}
	err = m.Remove(ctx())
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindOrphan {
		t.Fatalf("无租约残留时 Remove 必须报 orphan，实际 %v", err)
	}
	if len(f.writeCommands()) != 0 {
		t.Fatalf("无租约时不得写入: %v", f.writeCommands())
	}
	if own := ownChainsOf(f, 4); len(own) != 1 || own[0] != ChainUID {
		t.Fatalf("残留链必须原样保留待人工核对: %v", own)
	}
}
