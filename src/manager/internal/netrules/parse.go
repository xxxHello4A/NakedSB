package netrules

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// OwnChainPrefix marks user chains that belong to NakedSB.
const OwnChainPrefix = "NSB_"

// Mangle is a parsed `iptables -t mangle -S` snapshot. Parsing is strict: a
// snapshot without a builtin chain header is treated as a failed read so that
// "absent" can never be confused with "unreadable".
type Mangle struct {
	Policies map[string]string
	Chains   map[string][][]string
	User     []string
	Raw      []string
}

// ParseTable parses a full `-t <table> -S` listing of any iptables table
// (mangle for the classification chains, nat for the hybrid redirect hook).
// Parsing is strict for every table: a listing without a builtin chain header
// is a failed read, so "absent" can never be confused with "unreadable".
func ParseTable(out string) (*Mangle, error) {
	m := &Mangle{Policies: map[string]string{}, Chains: map[string][][]string{}}
	sawBuiltin := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		m.Raw = append(m.Raw, line)
		toks := strings.Fields(line)
		if len(toks) < 2 {
			return nil, fmt.Errorf("无法解析的 mangle 规则行: %q", line)
		}
		switch toks[0] {
		case "-P":
			if len(toks) < 3 {
				return nil, fmt.Errorf("无法解析的策略行: %q", line)
			}
			m.Policies[toks[1]] = toks[2]
			m.Chains[toks[1]] = nil
			sawBuiltin = true
		case "-N":
			m.Chains[toks[1]] = nil
			m.User = append(m.User, toks[1])
		case "-A":
			if len(toks) < 3 {
				return nil, fmt.Errorf("无法解析的追加行: %q", line)
			}
			m.Chains[toks[1]] = append(m.Chains[toks[1]], toks[2:])
		default:
			return nil, fmt.Errorf("未知的 mangle 行类型: %q", toks[0])
		}
	}
	if !sawBuiltin {
		return nil, errors.New("mangle 快照缺少内建链，读取失败")
	}
	return m, nil
}

// ParseMangle parses a full mangle table listing (the single table the classic
// layout touches). It is the historical entry point and now delegates to
// ParseTable, which accepts every table.
func ParseMangle(out string) (*Mangle, error) { return ParseTable(out) }

// HasChain reports whether a chain (builtin or user) is present.
func (m *Mangle) HasChain(name string) bool {
	_, ok := m.Chains[name]
	return ok
}

// Rules returns the rules of one chain.
func (m *Mangle) Rules(chain string) [][]string { return m.Chains[chain] }

// OwnChains lists NakedSB user chains present in the snapshot.
func (m *Mangle) OwnChains() []string {
	var out []string
	for _, c := range m.User {
		if strings.HasPrefix(c, OwnChainPrefix) {
			out = append(out, c)
		}
	}
	return out
}

// jumpTarget returns the -j target of a rule, if any.
func jumpTarget(rule []string) string {
	for i := 0; i+1 < len(rule); i++ {
		if rule[i] == "-j" || rule[i] == "-g" || rule[i] == "--goto" || rule[i] == "--jump" {
			return rule[i+1]
		}
	}
	return ""
}

// ReachableFromOutput returns the user chains reachable from OUTPUT, skipping
// NakedSB's own chains. Only the local output path can mark packets before
// routing, so POSTROUTING/INPUT chains must not veto a candidate bit.
func (m *Mangle) ReachableFromOutput() []string {
	seen := map[string]bool{}
	var order []string
	queue := []string{"OUTPUT"}
	for len(queue) > 0 {
		var next []string
		for _, chain := range queue {
			for _, rule := range m.Chains[chain] {
				target := jumpTarget(rule)
				if target == "" || strings.HasPrefix(target, OwnChainPrefix) {
					continue
				}
				if _, ok := m.Chains[target]; !ok {
					continue
				}
				if seen[target] {
					continue
				}
				seen[target] = true
				order = append(order, target)
				next = append(next, target)
			}
		}
		queue = next
	}
	return order
}

// MarkMasks extracts every fwmark mask written on a chain.
func MarkMasks(rules [][]string) []uint32 {
	var out []uint32
	for _, rule := range rules {
		for i := 0; i+1 < len(rule); i++ {
			switch rule[i] {
			case "--set-xmark":
				out = append(out, parseMask(rule[i+1]))
			case "--and-mark", "--or-mark", "--xor-mark":
				out = append(out, parseMask(rule[i+1]))
			case "--set-mark":
				out = append(out, 0xffffffff)
			}
		}
	}
	return out
}

// MarkMatchMasks extracts the masks of every `--mark value[/mask]` match in a
// rule set (packet mark and connmark matches both print this way). It is used
// to keep a hybrid commit away from a bit that a foreign rule already matches
// on, exactly like MarkMasks does for the bits a foreign rule writes.
func MarkMatchMasks(rules [][]string) []uint32 {
	var out []uint32
	for _, rule := range rules {
		for i := 0; i+1 < len(rule); i++ {
			if rule[i] != "--mark" {
				continue
			}
			spec := rule[i+1]
			mask := parseMask(spec)
			if !strings.Contains(spec, "/") {
				// iptables treats a bare --mark X as X/0xffffffff: compare all bits.
				mask = 0xffffffff
			}
			out = append(out, mask)
		}
	}
	return out
}

// parseMask turns "0x10000000/0x10000000" or "0x10000000" into a mask.
func parseMask(spec string) uint32 {
	if i := strings.IndexByte(spec, '/'); i >= 0 {
		spec = spec[i+1:]
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(spec, "0x"), "0X"), 16, 32)
	if err != nil {
		return 0xffffffff
	}
	return uint32(v)
}

// parseMarkValue reads the mark value of "0x10000000/0x10000000".
func parseMarkValue(spec string) uint32 {
	if i := strings.IndexByte(spec, '/'); i >= 0 {
		spec = spec[:i]
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(spec, "0x"), "0X"), 16, 32)
	if err != nil {
		return 0
	}
	return uint32(v)
}

// IPRule is one parsed `ip rule show` entry.
type IPRule struct {
	Pref      int
	HasPref   bool
	FWMark    uint32
	FWMask    uint32
	HasMark   bool
	Table     int
	TableName string
	Raw       string
}

var tableNames = map[string]int{
	"local": 255, "main": 254, "default": 253, "unspec": 0,
}

// ParseIPRules parses `ip -4 rule show` / `ip -6 rule show` output.
func ParseIPRules(out string) []IPRule {
	var rules []IPRule
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		r := IPRule{Raw: line}
		if i := strings.IndexByte(line, ':'); i > 0 {
			if p, err := strconv.Atoi(strings.TrimSpace(line[:i])); err == nil {
				r.Pref = p
				r.HasPref = true
			}
		}
		toks := strings.Fields(line)
		for i := 0; i+1 < len(toks); i++ {
			switch toks[i] {
			case "fwmark":
				spec := toks[i+1]
				r.HasMark = true
				r.FWMark = parseMarkValue(spec)
				r.FWMask = parseMask(spec)
			case "lookup", "table":
				name := toks[i+1]
				r.TableName = name
				if n, err := strconv.Atoi(name); err == nil {
					r.Table = n
				} else if n, ok := tableNames[name]; ok {
					r.Table = n
				}
			}
		}
		rules = append(rules, r)
	}
	return rules
}

// Addr is one address from `ip -o addr show`.
type Addr struct {
	Dev    string
	CIDR   string
	Family int
}

// ParseAddrShow parses `ip -4 -o addr show` / `ip -6 -o addr show scope global`.
func ParseAddrShow(out string, family int) []Addr {
	var addrs []Addr
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		toks := strings.Fields(line)
		if len(toks) < 4 {
			continue
		}
		dev := strings.TrimSuffix(toks[1], ":")
		want := "inet"
		if family == 6 {
			want = "inet6"
		}
		if toks[2] != want {
			continue
		}
		addrs = append(addrs, Addr{Dev: dev, CIDR: toks[3], Family: family})
	}
	return addrs
}

// LANEntries converts discovered addresses into the LAN exception list.
// Only directly connected subnets are used (v4 /16 or longer, v6 /64../128),
// loopback is skipped and anything overlapping FakeIP is dropped.
func LANEntries(addrs []Addr, family int) []string {
	var out []string
	seen := map[string]bool{}
	for _, a := range addrs {
		if a.Dev == "lo" {
			continue
		}
		ip, ipnet, err := net.ParseCIDR(a.CIDR)
		if err != nil {
			continue
		}
		ones, _ := ipnet.Mask.Size()
		if family == 4 {
			if ones < 16 || ip.To4() == nil {
				continue
			}
		} else {
			if ones < 64 || ones > 128 || ip.To4() != nil {
				continue
			}
			if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsLoopback() {
				continue
			}
		}
		cidr := ipnet.String()
		if overlapsFakeIP(cidr) {
			continue
		}
		if seen[cidr] {
			continue
		}
		seen[cidr] = true
		out = append(out, cidr)
		if len(out) >= 16 {
			break
		}
	}
	sortStrings(out)
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// Listener is one socket row from /proc/net/<proto>.
type Listener struct {
	Proto string
	IP    string
	Port  int
	State string
	Inode string
}

// ParseProcNet decodes a /proc/net/<proto> table.
func ParseProcNet(out, proto string) []Listener {
	var out2 []Listener
	for i, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || i == 0 && strings.HasPrefix(line, "sl") {
			continue
		}
		toks := strings.Fields(line)
		if len(toks) < 10 {
			continue
		}
		ip, port, err := DecodeProcAddr(toks[1])
		if err != nil {
			continue
		}
		out2 = append(out2, Listener{Proto: proto, IP: ip, Port: port, State: normalizeProcNetState(toks[3]), Inode: toks[9]})
	}
	return out2
}

// normalizeProcNetState strips vendor high-bit flags (such as 0x80 set by
// OPLUS/ColorOS kernels on IP_TRANSPARENT sockets: 0x8A -> 0A, 0x87 -> 07)
// and normalises hex casing to uppercase 2-digit form. The standard Linux
// TCP/UDP states only occupy the low bits (0x01..0x0C), so masking bit 7 never
// turns a non-listening state into a listening one (0x81 stays 01).
func normalizeProcNetState(raw string) string {
	v, err := strconv.ParseUint(raw, 16, 8)
	if err != nil {
		return strings.ToUpper(raw)
	}
	return fmt.Sprintf("%02X", v&0x7f)
}

// DecodeProcAddr decodes the little-endian hex "ADDR:PORT" of /proc/net.
func DecodeProcAddr(s string) (string, int, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return "", 0, errors.New("地址格式非法")
	}
	portVal, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return "", 0, err
	}
	raw, err := hex.DecodeString(parts[0])
	if err != nil {
		return "", 0, err
	}
	switch len(raw) {
	case 4:
		ip := net.IPv4(raw[3], raw[2], raw[1], raw[0])
		return ip.String(), int(portVal), nil
	case 16:
		// Four little-endian 32-bit words.
		out := make([]byte, 16)
		for w := 0; w < 4; w++ {
			for b := 0; b < 4; b++ {
				out[w*4+b] = raw[w*4+3-b]
			}
		}
		return net.IP(out).String(), int(portVal), nil
	}
	return "", 0, errors.New("地址长度非法")
}

// ruleLine renders a rule as a literal "-A CHAIN ..." line.
func ruleLine(chain string, rule []string) string {
	return "-A " + chain + " " + strings.Join(rule, " ")
}

// aliases maps option aliases accepted by xtables onto the canonical spelling.
var optionAliases = map[string]string{
	"--protocol": "-p", "--jump": "-j", "--match": "-m",
	"--source": "-s", "--destination": "-d",
	"--in-interface": "-i", "--out-interface": "-o",
	"--source-port": "--sport", "--destination-port": "--dport",
	"--state": "--ctstate",
}

// protoModules are extension names implicitly loaded by "-p <proto>", which
// `iptables -S` prints explicitly ("-p tcp -m tcp --dport 53").
var protoModules = map[string]bool{"tcp": true, "udp": true, "udplite": true, "icmp": true, "icmpv6": true, "sctp": true, "dccp": true}

// normalizeHex canonicalises a hex literal: lowercase, 0x prefix, no padding.
func normalizeHex(tok string) string {
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(tok), "0x"), 16, 64)
	if err != nil {
		return strings.ToLower(tok)
	}
	return fmt.Sprintf("0x%x", v)
}

// normalizeMarkSpec canonicalises "value/mask" mark arguments into an explicit
// value/mask pair. A bare value means a full 0xffffffff mask (the kernel and
// iptables treat `--set-mark X` as `--set-xmark X/0xffffffff`), and that is
// semantically different from `--set-xmark X/X`: a full mask rewrites every
// bit, while a partial mask keeps the bits outside it. The two are therefore
// never folded together, and the written value and affected bits are compared
// exactly.
func normalizeMarkSpec(spec string) string {
	val := spec
	mask := "0xffffffff"
	if i := strings.IndexByte(spec, '/'); i >= 0 {
		val, mask = spec[:i], spec[i+1:]
	}
	v, err1 := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(val), "0x"), 16, 32)
	m, err2 := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(mask), "0x"), 16, 32)
	if err1 != nil || err2 != nil {
		return strings.ToLower(spec)
	}
	return fmt.Sprintf("0x%08x/0x%08x", uint32(v), uint32(m))
}

// normalizeCtStates sorts and lowercases a conntrack state list, because
// iptables prints RELATED before ESTABLISHED regardless of input order.
func normalizeCtStates(spec string) string {
	parts := strings.Split(strings.ToLower(spec), ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// ruleGroup is one option together with its arguments ("-p tcp").
type ruleGroup struct {
	key  string
	args []string
}

// groupTokens splits rule arguments into option groups. "!" belongs to the
// option that follows it ("! --uid-owner 10001").
func groupTokens(tokens []string) []ruleGroup {
	var groups []ruleGroup
	neg := false
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if t == "!" {
			neg = true
			continue
		}
		if !strings.HasPrefix(t, "-") {
			// Stray value: attach to the previous group.
			if len(groups) > 0 {
				groups[len(groups)-1].args = append(groups[len(groups)-1].args, strings.ToLower(t))
			}
			continue
		}
		key := strings.ToLower(t)
		if a, ok := optionAliases[key]; ok {
			key = a
		}
		if key == "--set-mark" {
			// --set-mark X == --set-xmark X/0xffffffff
			key = "--set-xmark"
		}
		g := ruleGroup{key: key}
		if neg {
			g.key = "!" + g.key
			neg = false
		}
		// Collect the option's arguments (everything up to the next option).
		for i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-") && tokens[i+1] != "!" {
			i++
			g.args = append(g.args, canonicalValue(key, tokens[i]))
		}
		groups = append(groups, g)
	}
	return groups
}

// canonicalValue normalises one option argument.
func canonicalValue(key, val string) string {
	switch key {
	case "--set-xmark", "--mark", "--tproxy-mark", "--and-mark", "--or-mark", "--xor-mark":
		return normalizeMarkSpec(val)
	case "--ctstate":
		return normalizeCtStates(val)
	}
	v := strings.ToLower(val)
	if strings.HasPrefix(v, "0x") {
		return normalizeHex(v)
	}
	return v
}

// canonicalRule renders a rule line in a comparison-canonical form. Option
// groups inside one rule are sorted (iptables prints them in its own order and
// adds implicit "-m tcp" matches), while the order of rules in a chain is never
// changed: it is compared position by position by the caller.
func canonicalRule(line string) string {
	toks := strings.Fields(line)
	if len(toks) >= 2 && (strings.EqualFold(toks[0], "-A") || strings.EqualFold(toks[0], "-I")) {
		chain := strings.ToLower(toks[1])
		return "-a " + chain + " " + canonicalArgs(toks[2:])
	}
	return canonicalArgs(toks)
}

// canonicalArgs renders the argument groups of one rule in canonical order.
func canonicalArgs(tokens []string) string {
	groups := groupTokens(tokens)
	rendered := make([]string, 0, len(groups))
	for _, g := range groups {
		// The implicit protocol match carries no information beyond "-p tcp".
		if g.key == "-m" && len(g.args) == 1 && protoModules[g.args[0]] {
			implicit := false
			for _, other := range groups {
				if other.key == "-p" && len(other.args) == 1 && other.args[0] == g.args[0] {
					implicit = true
				}
			}
			if implicit {
				continue
			}
		}
		rendered = append(rendered, strings.TrimSpace(g.key+" "+strings.Join(g.args, " ")))
	}
	sort.Strings(rendered)
	return strings.Join(rendered, " ")
}

// normalizeRule renders a rule line in canonical form for comparisons.
func normalizeRule(line string) string { return canonicalRule(line) }

// HasRuleLine reports whether a chain contains a rule semantically equal to the
// expected one.
func (m *Mangle) HasRuleLine(chain string, rule []string) bool {
	want := normalizeRule(ruleLine(chain, rule))
	for _, r := range m.Chains[chain] {
		if normalizeRule(ruleLine(chain, r)) == want {
			return true
		}
	}
	return false
}

// ParseLinkShow parses `ip -o link show` and returns the interface names in
// listing order. Every line has the shape
//
//	<index>: <name>[@<peer>]: <flags> mtu ... \    link/...
//
// so the name is the text between the first ": " and the next ":", with the
// "@peer" suffix (a veth/ifb style peer) dropped. Unparsable lines are skipped:
// they can only come from a truncated listing, and a missing interface simply
// means "nothing to take over" rather than a wrong interface being used.
func ParseLinkShow(out string) []string {
	var names []string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		i := strings.Index(line, ": ")
		if i < 0 {
			continue
		}
		rest := line[i+2:]
		if j := strings.IndexByte(rest, ':'); j >= 0 {
			rest = rest[:j]
		}
		name := strings.TrimSpace(rest)
		if k := strings.IndexByte(name, '@'); k >= 0 {
			name = name[:k]
		}
		if name == "" {
			continue
		}
		names = append(names, name)
	}
	return names
}
