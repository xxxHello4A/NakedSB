package netrules

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeSystem is an offline model of iptables-legacy mangle tables, RPDB rules
// and routing tables. No real network command is ever executed.
type fakeSystem struct {
	mu     sync.Mutex
	chains map[int]map[string][][]string // family -> chain -> rules (mangle)
	// nat is the IPv4 nat table. IPv6 has no nat table at all (Android's
	// ip6tables rejects it), which is modelled by the -t nat branch below: it
	// is a hard error, so a stray IPv6 nat command can never pass silently.
	nat     map[string][][]string
	ipRules map[int][]fakeRule
	routes  map[int]map[int][]string // family -> table -> lines
	addrOut map[int]string
	// linkOut is the `ip -o link show` listing. It carries no shared interface
	// by default, so the tether takeover discovers nothing unless a test adds
	// one; a test that enables tether takeover models the hotspot interfaces
	// here.
	linkOut   string
	failOn    map[string]int  // command key -> exit code
	lockOn    map[string]bool // command key -> simulate an xtables lock timeout (exit 4)
	calls     []string
	rawCalls  []string
	writes    []string
	missing   map[string]bool
	writeFail string // fail when the command contains this substring
	// noRedirect drops the REDIRECT --to-ports option from the help output, so
	// a kernel/tool without nat REDIRECT support can be modelled.
	noRedirect bool
	// realPrint mimics iptables -S, which prints the implicit "-m tcp"/"-m udp"
	// match modules and the kernel's conntrack state order.
	realPrint bool
}

type fakeRule struct {
	Pref int
	Mark uint32
	// Mask defaults to Mark (a symmetric fwmark spec) unless set, so tests can
	// model a kernel rule whose mask drifted from the value.
	Mask  uint32
	Table int
	Other string
}

func newFake() *fakeSystem {
	f := &fakeSystem{
		chains:  map[int]map[string][][]string{},
		ipRules: map[int][]fakeRule{},
		routes:  map[int]map[int][]string{},
		addrOut: map[int]string{},
		failOn:  map[string]int{},
		lockOn:  map[string]bool{},
		missing: map[string]bool{},
	}
	for _, ver := range []int{4, 6} {
		f.chains[ver] = map[string][][]string{
			"PREROUTING":  {},
			"INPUT":       {},
			"FORWARD":     {},
			"OUTPUT":      {},
			"POSTROUTING": {},
		}
		f.routes[ver] = map[int][]string{}
		f.ipRules[ver] = []fakeRule{
			{Pref: 0, Other: "from all lookup local"},
			{Pref: 32766, Other: "from all lookup main"},
			{Pref: 32767, Other: "from all lookup default"},
		}
	}
	f.nat = map[string][][]string{
		"PREROUTING":  {},
		"INPUT":       {},
		"OUTPUT":      {},
		"POSTROUTING": {},
	}
	f.addrOut[4] = "1: lo    inet 127.0.0.1/8 scope host lo\n2: wlan0    inet 192.168.1.5/24 brd 192.168.1.255 scope global wlan0\n"
	f.addrOut[6] = "1: lo    inet6 ::1/128 scope host lo\n2: wlan0    inet6 fd00:1::5/64 scope global wlan0\n"
	f.linkOut = "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n" +
		"2: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DORMANT group default qlen 3000\\    link/ether 02:00:00:00:00:01 brd ff:ff:ff:ff:ff:ff\n" +
		"3: rmnet_data0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000\\    link/ether 02:00:00:00:00:02 brd ff:ff:ff:ff:ff:ff\n"
	return f
}

func (f *fakeSystem) LookPath(name string) (string, error) {
	if f.missing[name] {
		return "", fmt.Errorf("找不到 %s", name)
	}
	return "/system/bin/" + name, nil
}

func key(name string, args []string) string { return name + " " + strings.Join(args, " ") }

// splitGuard drops the "-w N" lock-wait pair the manager prefixes to every
// xtables invocation. The fake behaves exactly like the real tool (which
// accepts the option and acts identically), and its comparison keys stay in the
// pre-lock-wait spelling so every assertion written before the option existed
// keeps its meaning. TestRealArgvAlwaysCarriesLockWait asserts the real argv instead.
func splitGuard(name string, args []string) []string {
	if name != "iptables" && name != "ip6tables" {
		return args
	}
	if len(args) >= 2 && args[0] == "-w" {
		return args[2:]
	}
	return args
}

// cmdKey is the comparison key of one command: the tool plus the argv without
// the lock-wait guard.
func cmdKey(name string, args []string) string {
	return name + " " + strings.Join(splitGuard(name, args), " ")
}

func (f *fakeSystem) Run(ctx context.Context, path string, args ...string) (Result, error) {
	name := filepath.Base(path)
	f.mu.Lock()
	defer f.mu.Unlock()
	k := cmdKey(name, args)
	f.calls = append(f.calls, k)
	f.rawCalls = append(f.rawCalls, key(name, args))
	if f.lockOn[k] {
		// What iptables-legacy prints when the xtables lock is still held after
		// the wait: exit code 4, nothing changed.
		return Result{Out: "Another app is currently holding the xtables lock. Perhaps you want to use the -w option?", Code: 4}, nil
	}
	if code, ok := f.failOn[k]; ok {
		return Result{Out: "injected failure", Code: code}, nil
	}
	if f.writeFail != "" && isWrite(name, args) && strings.Contains(k, f.writeFail) {
		return Result{Out: "injected write failure", Code: 1}, nil
	}
	switch name {
	case "iptables", "ip6tables":
		return f.xtables(name, args)
	case "ip":
		return f.ip(args)
	}
	return Result{Out: "unknown tool", Code: 127}, nil
}

func (f *fakeSystem) xtables(name string, args []string) (Result, error) {
	ver := 4
	if name == "ip6tables" {
		ver = 6
	}
	// Help probes: claim full support (unless the test models a tool without
	// nat REDIRECT support).
	for _, a := range args {
		if a == "-h" {
			out := "--tproxy-mark --set-xmark --mark --set-mark"
			if !f.noRedirect {
				out += " --to-ports"
			}
			return Result{Out: out, Code: 0}, nil
		}
	}
	// Strip the lock-wait guard and the table selector. The mangle table and
	// the (IPv4 only) nat table are modelled; IPv6 nat does not exist.
	rest := splitGuard(name, args)
	table := MangleTable
	if len(rest) >= 2 && rest[0] == "-t" {
		table = rest[1]
		rest = rest[2:]
	}
	var tbl map[string][][]string
	if table == NatTable {
		// IPv6 has no nat table at all (Android's ip6tables has none, and the
		// Linux kernel only builds ip6table_nat as a rarely present module), so
		// a stray IPv6 nat command is a hard error and can never pass silently.
		if name == "ip6tables" {
			return Result{Out: "ip6tables: can't initialize ip6tables table `nat': Table does not exist (do you need to insmod?)", Code: 3}, nil
		}
		tbl = f.nat
		// The nat table has no FORWARD chain.
		if _, ok := tbl["FORWARD"]; ok {
			delete(tbl, "FORWARD")
		}
	} else {
		tbl = f.chains[ver]
	}
	if len(rest) == 0 {
		return Result{Out: "usage", Code: 2}, nil
	}
	switch rest[0] {
	case "-S":
		if len(rest) >= 2 {
			chain := rest[1]
			rules, ok := tbl[chain]
			if !ok {
				return Result{Out: name + ": No chain/target/match by that name", Code: 1}, nil
			}
			var b strings.Builder
			for _, r := range rules {
				b.WriteString("-A " + chain + " " + strings.Join(f.printRule(r), " ") + "\n")
			}
			return Result{Out: b.String(), Code: 0}, nil
		}
		return Result{Out: f.renderTable(tbl, table), Code: 0}, nil
	case "-N":
		chain := rest[1]
		if _, ok := tbl[chain]; ok {
			return Result{Out: "Chain already exists", Code: 1}, nil
		}
		tbl[chain] = nil
		return Result{Code: 0}, nil
	case "-A":
		chain := rest[1]
		if _, ok := tbl[chain]; !ok {
			return Result{Out: "No chain", Code: 1}, nil
		}
		tbl[chain] = append(tbl[chain], append([]string{}, rest[2:]...))
		return Result{Code: 0}, nil
	case "-I":
		chain := rest[1]
		rules, ok := tbl[chain]
		if !ok {
			return Result{Out: "No chain", Code: 1}, nil
		}
		idx := 0
		body := rest[2:]
		if n, err := strconv.Atoi(body[0]); err == nil {
			idx = n - 1
			body = body[1:]
		}
		if idx < 0 || idx > len(rules) {
			idx = len(rules)
		}
		out := make([][]string, 0, len(rules)+1)
		out = append(out, rules[:idx]...)
		out = append(out, append([]string{}, body...))
		out = append(out, rules[idx:]...)
		tbl[chain] = out
		return Result{Code: 0}, nil
	case "-D":
		chain := rest[1]
		rules, ok := tbl[chain]
		if !ok {
			return Result{Out: "No chain", Code: 1}, nil
		}
		// iptables matches the rule spec semantically, not textually.
		want := normalizeRule("-A " + chain + " " + strings.Join(rest[2:], " "))
		for i, r := range rules {
			if normalizeRule("-A "+chain+" "+strings.Join(r, " ")) == want {
				tbl[chain] = append(rules[:i:i], rules[i+1:]...)
				return Result{Code: 0}, nil
			}
		}
		return Result{Out: "Bad rule (does a matching rule exist in that chain?)", Code: 1}, nil
	case "-F":
		chain := rest[1]
		if _, ok := tbl[chain]; !ok {
			return Result{Out: "No chain", Code: 1}, nil
		}
		tbl[chain] = nil
		return Result{Code: 0}, nil
	case "-X":
		chain := rest[1]
		if _, ok := tbl[chain]; !ok {
			return Result{Out: "No chain", Code: 1}, nil
		}
		delete(tbl, chain)
		return Result{Code: 0}, nil
	}
	return Result{Out: "unsupported", Code: 2}, nil
}

func (f *fakeSystem) renderTable(tbl map[string][][]string, table string) string {
	var chains []string
	for c := range tbl {
		chains = append(chains, c)
	}
	sort.Strings(chains)
	builtins := []string{"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"}
	if table == NatTable {
		builtins = []string{"PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"}
	}
	var b strings.Builder
	for _, c := range builtins {
		fmt.Fprintf(&b, "-P %s ACCEPT\n", c)
	}
	for _, c := range chains {
		switch c {
		case "PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING":
			continue
		}
		fmt.Fprintf(&b, "-N %s\n", c)
	}
	for _, c := range chains {
		for _, r := range tbl[c] {
			fmt.Fprintf(&b, "-A %s %s\n", c, strings.Join(f.printRule(r), " "))
		}
	}
	return b.String()
}

// printRule renders one rule the way real iptables -S does.
func (f *fakeSystem) printRule(rule []string) []string {
	if !f.realPrint {
		return rule
	}
	out := make([]string, 0, len(rule)+2)
	proto := ""
	hasMod := map[string]bool{}
	for i := 0; i+1 < len(rule); i++ {
		if rule[i] == "-p" {
			proto = rule[i+1]
		}
		if rule[i] == "-m" {
			hasMod[rule[i+1]] = true
		}
	}
	for i := 0; i < len(rule); i++ {
		tok := rule[i]
		out = append(out, tok)
		if tok == "-p" && i+1 < len(rule) {
			// Real iptables prints the implicit match module right after -p.
			out = append(out, rule[i+1])
			if proto != "" && !hasMod[proto] {
				out = append(out, "-m", proto)
				hasMod[proto] = true
			}
			i++
			continue
		}
		// Real iptables prints conntrack states in its own order.
		if tok == "--ctstate" && i+1 < len(rule) && rule[i+1] == "ESTABLISHED,RELATED" {
			out = append(out, "RELATED,ESTABLISHED")
			i++
		}
	}
	// Real iptables prints TPROXY options in its own order.
	if len(out) > 6 && out[len(out)-5] == "--on-ip" {
		// --on-ip X --on-port Y --tproxy-mark Z  ->  --on-port Y --on-ip X --tproxy-mark Z
		ip, port := out[len(out)-4], out[len(out)-2]
		out[len(out)-4], out[len(out)-2] = port, ip
	}
	return out
}

func (f *fakeSystem) renderRules(ver int) string {
	var b strings.Builder
	for _, r := range f.ipRules[ver] {
		if r.Other != "" {
			fmt.Fprintf(&b, "%d:\t%s\n", r.Pref, r.Other)
			continue
		}
		mask := r.Mask
		if mask == 0 {
			mask = r.Mark
		}
		fmt.Fprintf(&b, "%d:\tfrom all fwmark 0x%x/0x%x lookup %d\n", r.Pref, r.Mark, mask, r.Table)
	}
	return b.String()
}

func (f *fakeSystem) ip(args []string) (Result, error) {
	ver := 4
	rest := args
	if len(rest) > 0 && (rest[0] == "-4" || rest[0] == "-6") {
		if rest[0] == "-6" {
			ver = 6
		}
		rest = rest[1:]
	}
	if len(rest) == 0 {
		return Result{Out: "usage", Code: 2}, nil
	}
	switch rest[0] {
	case "-o":
		// ip -o link show (family agnostic interface list)
		if len(rest) > 1 && rest[1] == "link" {
			return Result{Out: f.linkOut, Code: 0}, nil
		}
		// ip -4 -o addr show [scope global]
		return Result{Out: f.addrOut[ver], Code: 0}, nil
	case "rule":
		switch rest[1] {
		case "show":
			return Result{Out: f.renderRules(ver), Code: 0}, nil
		case "add":
			mark, table, pref := parseRuleAdd(rest[2:])
			if f.prefUsed(ver, pref) != nil {
				return Result{Out: "RTNETLINK answers: File exists", Code: 2}, nil
			}
			f.ipRules[ver] = append(f.ipRules[ver], fakeRule{Pref: pref, Mark: mark, Table: table})
			return Result{Code: 0}, nil
		case "del":
			mark, table, pref := parseRuleAdd(rest[2:])
			for i, r := range f.ipRules[ver] {
				if r.Pref == pref && r.Mark == mark && r.Table == table {
					f.ipRules[ver] = append(f.ipRules[ver][:i], f.ipRules[ver][i+1:]...)
					return Result{Code: 0}, nil
				}
			}
			return Result{Out: "RTNETLINK answers: No such file or directory", Code: 2}, nil
		}
	case "route":
		switch rest[1] {
		case "show":
			table := 254
			for i := 0; i < len(rest)-1; i++ {
				if rest[i] == "table" {
					table, _ = strconv.Atoi(rest[i+1])
				}
			}
			lines := f.routes[ver][table]
			return Result{Out: strings.Join(lines, "\n"), Code: 0}, nil
		case "add":
			table := 254
			for i := 0; i < len(rest)-1; i++ {
				if rest[i] == "table" {
					table, _ = strconv.Atoi(rest[i+1])
				}
			}
			line := "local default dev lo scope host"
			if ver == 6 {
				line = "local default dev lo metric 1024 pref medium"
			}
			f.routes[ver][table] = append(f.routes[ver][table], line)
			return Result{Code: 0}, nil
		case "del":
			table := 254
			for i := 0; i < len(rest)-1; i++ {
				if rest[i] == "table" {
					table, _ = strconv.Atoi(rest[i+1])
				}
			}
			f.routes[ver][table] = nil
			return Result{Code: 0}, nil
		}
	}
	return Result{Out: "unsupported", Code: 2}, nil
}

func (f *fakeSystem) prefUsed(ver, pref int) error {
	for _, r := range f.ipRules[ver] {
		if r.Pref == pref {
			return errors.New("used")
		}
	}
	return nil
}

func parseRuleAdd(args []string) (mark uint32, table, pref int) {
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "fwmark":
			mark = parseMarkValue(args[i+1])
		case "lookup":
			table, _ = strconv.Atoi(args[i+1])
		case "pref":
			pref, _ = strconv.Atoi(args[i+1])
		}
	}
	return
}

// rawCallsLocked returns the verbatim argv lines the manager passed, lock-wait
// guard included (copy, safe to inspect from tests).
func (f *fakeSystem) rawCallsLocked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.rawCalls...)
}

// rawWriteCommands lists every mutating command exactly as it was passed.
func (f *fakeSystem) rawWriteCommands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.rawCalls {
		parts := strings.SplitN(c, " ", 2)
		if isWrite(parts[0], strings.Fields(parts[1])) {
			out = append(out, c)
		}
	}
	return out
}

// writeCommands lists every mutating command issued (ordered).
func (f *fakeSystem) writeCommands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		parts := strings.SplitN(c, " ", 2)
		if isWrite(parts[0], strings.Fields(parts[1])) {
			out = append(out, c)
		}
	}
	return out
}

// The fake core process identity. Tests that need a foreign or recycled pid
// change these values or the fake proc tree.
const (
	fakeCorePID   = 4242
	fakeCoreTicks = 987654
	fakeTCPInode  = "2001"
	fakeUDPInode  = "2002"
	fakeTCP6Inode = "2003"
	fakeUDP6Inode = "2004"
)

// fakeStat renders a /proc/<pid>/stat line whose field 22 is ticks.
func fakeStat(pid int, ticks uint64) string {
	rest := []string{"S"}
	for i := 0; i < 18; i++ {
		rest = append(rest, "0")
	}
	rest = append(rest, strconv.FormatUint(ticks, 10))
	return fmt.Sprintf("%d (sing-box) %s 0 0", pid, strings.Join(rest, " "))
}

// procRoot writes a fake /proc tree and returns its path. The tree contains the
// fake core process (stat + fd table with the four listener socket inodes), so
// listener ownership can be verified the same way as on a real device.
func procRoot(t *testing.T, withListeners bool) string {
	t.Helper()
	dir := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("sys/net/ipv4/conf/all/rp_filter", "0\n")
	write("sys/net/ipv4/conf/lo/rp_filter", "0\n")
	write("sys/net/ipv6/conf/all/disable_ipv6", "0\n")
	write(strconv.Itoa(fakeCorePID)+"/stat", fakeStat(fakeCorePID, fakeCoreTicks)+"\n")
	for i, ino := range []string{fakeTCPInode, fakeUDPInode, fakeTCP6Inode, fakeUDP6Inode} {
		link := filepath.Join(dir, strconv.Itoa(fakeCorePID), "fd", strconv.Itoa(3+i))
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("socket:["+ino+"]", link); err != nil {
			t.Fatal(err)
		}
	}
	if withListeners {
		rows := func(port, state, inode string) string {
			var b strings.Builder
			b.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
			fmt.Fprintf(&b, "   0: %s 00000000:0000 %s 00000000:00000000 00:00000000 00000000     0        0 %s 1 0000000000000000 100 0 0 10 0\n", port, state, inode)
			return b.String()
		}
		write("net/tcp", rows("0100007F:1ED5", "0A", fakeTCPInode))
		write("net/udp", rows("0100007F:1ED5", "07", fakeUDPInode))
		write("net/tcp6", rows("00000000000000000000000001000000:1ED5", "0A", fakeTCP6Inode))
		write("net/udp6", rows("00000000000000000000000001000000:1ED5", "07", fakeUDP6Inode))
	}
	return dir
}

// newTestManager wires a Manager against the fake system, including the fake
// core process identity that listener ownership is verified against.
func newTestManager(t *testing.T, f *fakeSystem, withListeners bool) (*Manager, string) {
	t.Helper()
	lease := filepath.Join(t.TempDir(), "netrules-lease.json")
	m := New(Options{
		Exec:      f,
		LeasePath: lease,
		ProcRoot:  procRoot(t, withListeners),
		CorePID:   func() int { return fakeCorePID },
		CoreStart: func() uint64 { return fakeCoreTicks },
	})
	return m, lease
}
