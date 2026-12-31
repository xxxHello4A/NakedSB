package netrules

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Fake /proc helpers for the hybrid socket layout
// ---------------------------------------------------------------------------

// procRow is one listener socket row of a fake /proc/net table.
type procRow struct {
	addr  string // hex address as /proc/net prints it
	state string // 0A listening TCP, 07 bound UDP
	inode string
}

// v4Addr renders an IPv4 address and port the way /proc/net/<proto> prints it
// (little-endian hex address, big-endian hex port).
func v4Addr(ip string, port int) string {
	b := net.ParseIP(ip).To4()
	if b == nil {
		panic("not an IPv4 address: " + ip)
	}
	return fmt.Sprintf("%02X%02X%02X%02X:%04X", b[3], b[2], b[1], b[0], port)
}

// v6LoopAddr renders ::1 and a port the way /proc/net/<proto>6 prints it.
func v6LoopAddr(port int) string {
	return fmt.Sprintf("00000000000000000000000001000000:%04X", port)
}

// procTable renders a complete /proc/net/<proto> table.
func procTable(rows ...procRow) string {
	var b strings.Builder
	b.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	for i, r := range rows {
		fmt.Fprintf(&b, "   %d: %s 00000000:0000 %s 00000000:00000000 00:00000000 00000000     0        0 %s 1 0000000000000000 100 0 0 10 0\n",
			i, r.addr, r.state, r.inode)
	}
	return b.String()
}

// procRootNet builds a fake /proc tree whose listener tables are exactly the
// given ones. The fake core process identity and its fd table (which owns the
// four inodes of the standard fake layout) are the same as in procRoot.
func procRootNet(t *testing.T, files map[string]string) string {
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
	for rel, content := range files {
		write(rel, content)
	}
	return dir
}

// procRootHybrid is the socket layout hybrid mode requires: IPv4 TCP on the
// redirect port 127.0.0.1:7892, IPv4 UDP on the TPROXY port 127.0.0.1:7893, and
// the IPv6 TPROXY pair on ::1:7893.
func procRootHybrid(t *testing.T) string {
	t.Helper()
	return procRootNet(t, map[string]string{
		"net/tcp":  procTable(procRow{addr: v4Addr("127.0.0.1", RedirectPort), state: "0A", inode: fakeTCPInode}),
		"net/udp":  procTable(procRow{addr: v4Addr("127.0.0.1", TProxyPort), state: "07", inode: fakeUDPInode}),
		"net/tcp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "0A", inode: fakeTCP6Inode}),
		"net/udp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "07", inode: fakeUDP6Inode}),
	})
}

// procRootBoth is a core that listens on both the redirect port and the classic
// TPROXY ports: the socket set a mode switch passes through on a real device.
func procRootBoth(t *testing.T) string {
	t.Helper()
	return procRootNet(t, map[string]string{
		"net/tcp": procTable(
			procRow{addr: v4Addr("127.0.0.1", RedirectPort), state: "0A", inode: fakeTCPInode},
			procRow{addr: v4Addr("127.0.0.1", TProxyPort), state: "0A", inode: fakeTCPInode},
		),
		"net/udp":  procTable(procRow{addr: v4Addr("127.0.0.1", TProxyPort), state: "07", inode: fakeUDPInode}),
		"net/tcp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "0A", inode: fakeTCP6Inode}),
		"net/udp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "07", inode: fakeUDP6Inode}),
	})
}

// newHybridManager wires a Manager in hybrid mode against the fake system.
func newHybridManager(t *testing.T, f *fakeSystem) (*Manager, string) {
	t.Helper()
	return newHybridManagerWithRoot(t, f, procRootHybrid(t))
}

func newHybridManagerWithRoot(t *testing.T, f *fakeSystem, root string) (*Manager, string) {
	t.Helper()
	lease := filepath.Join(t.TempDir(), "netrules-lease.json")
	m := New(Options{
		Exec:      f,
		LeasePath: lease,
		ProcRoot:  root,
		CorePID:   func() int { return fakeCorePID },
		CoreStart: func() uint64 { return fakeCoreTicks },
		Hybrid:    true,
	})
	return m, lease
}

// hybridParams is the parameter set a committed hybrid lease carries.
func hybridParams(mark string) Params {
	return Params{Mark: mark, Table: 7100, Pref: PrefMin, Port: TProxyPort, V4: true, V6: true,
		Scope: Scope{Kind: ScopeAll}, LAN4: []string{"192.168.1.0/24"}, LAN6: []string{"fd00:1::/64"}, Hybrid: true}
}

// natHookKey is the fake command key of the hybrid nat insert.
func natHookKey(p Params) string {
	return "iptables " + strings.Join(NatHook(p, 4)[0], " ")
}

// ---------------------------------------------------------------------------
// Happy path
// ---------------------------------------------------------------------------

// Scenario: hybrid mode. IPv4 TCP is redirected by one nat OUTPUT rule matched
// on the connmark, IPv4 UDP keeps TPROXY 7893 and every IPv6 rule stays exactly
// the classic TPROXY model. Nothing about the classic layout may change.
func TestHybridApplyInstallsRedirectAndKeepsV6TProxy(t *testing.T) {
	f := newFake()
	m, leasePath := newHybridManager(t, f)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// --- 1. The lease records the mode and the nat ownership.
	l, err := LoadLease(leasePath)
	if err != nil || l == nil {
		t.Fatalf("租约缺失: %v", err)
	}
	if !l.Hybrid || !l.Owns(natLeaseKey) || l.State != LeaseActive {
		t.Fatalf("租约应记录混合模式与 nat 所有权: %s", l.Describe())
	}
	if l.Model != LeaseModel {
		t.Fatalf("混合模式不得改变规则模型编号: %d", l.Model)
	}

	// --- 2. IPv4 mangle model: the packet mark is UDP only, the connmark is
	//        set for both protocols, and the TPROXY dispatch chain is UDP only.
	out4 := f.chains[4][ChainOut]
	for _, r := range out4 {
		line := strings.Join(r, " ")
		if strings.Contains(line, "-p tcp") && strings.Contains(line, "-j MARK") {
			t.Errorf("IPv4 TCP 不得打包标记（会被路由进 TPROXY 表）: %s", line)
		}
		if strings.Contains(line, "-p tcp") && strings.Contains(line, "TPROXY") {
			t.Errorf("IPv4 不应再有 TCP TPROXY: %s", line)
		}
	}
	if ruleIndex(out4, "-p udp -m conntrack --ctstate NEW -j CONNMARK --set-xmark "+markSpec(l.Mark)) < 0 {
		t.Errorf("IPv4 UDP 缺少 NEW connmark: %v", out4)
	}
	if ruleIndex(out4, "-p udp -m connmark --mark "+markSpec(l.Mark)+" -j MARK --set-xmark "+markSpec(l.Mark)) < 0 {
		t.Errorf("IPv4 UDP 缺少包标记（TPROXY 需要）: %v", out4)
	}
	if ruleIndex(out4, "-p tcp -m conntrack --ctstate NEW -j CONNMARK --set-xmark "+markSpec(l.Mark)) < 0 {
		t.Errorf("IPv4 TCP 缺少 NEW connmark（nat REDIRECT 依赖它）: %v", out4)
	}
	// Exceptions are unchanged and precede the connmark rules.
	if ruleIndex(out4, "--uid-owner 0 --gid-owner 17999") < 0 || ruleIndex(out4, "-d 127.0.0.0/8") < 0 ||
		ruleIndex(out4, "--uid-owner 1001") < 0 || ruleIndex(out4, "--uid-owner 1000") < 0 ||
		ruleIndex(out4, "-d 192.168.1.0/24") < 0 {
		t.Errorf("混合模式的分类例外必须完整保留: %v", out4)
	}
	if len(f.chains[4][ChainPre]) != 1 || ruleIndex(f.chains[4][ChainPre], "--on-port 7893") < 0 {
		t.Errorf("IPv4 NSB_PRE 只应有 UDP TPROXY 一条: %v", f.chains[4][ChainPre])
	}

	// --- 3. IPv6 stays exactly the classic model.
	wantLegacy := Params{Mark: l.Mark, Table: l.Table, Pref: l.Pref, Port: TProxyPort, V4: true, V6: true,
		Scope: Scope{Kind: ScopeAll}, LAN4: []string{"192.168.1.0/24"}, LAN6: []string{"fd00:1::/64"}}
	for _, c := range ChainModels(wantLegacy, 6) {
		got := f.chains[6][c.Chain]
		if len(got) != len(c.Rules) {
			t.Fatalf("IPv6 %s 规则数量不符: %d vs %d", c.Chain, len(got), len(c.Rules))
		}
		for i := range got {
			if normalizeRule(ruleLine(c.Chain, got[i])) != normalizeRule(ruleLine(c.Chain, c.Rules[i])) {
				t.Fatalf("IPv6 %s 第 %d 条必须与旧模式完全一致: %s", c.Chain, i+1, strings.Join(got[i], " "))
			}
		}
	}

	// --- 4. One nat rule, IPv4 only, and no IPv6 nat command ever.
	if nat := f.nat["OUTPUT"]; len(nat) != 1 {
		// The fake seeds OUTPUT empty, so exactly our one rule must be there.
		t.Fatalf("nat OUTPUT 应有且仅有 1 条规则: %v", nat)
	}
	natRule := f.nat["OUTPUT"][0]
	line := strings.Join(natRule, " ")
	for _, want := range []string{"-p tcp", "-m conntrack --ctstate NEW", "! -o lo",
		"-m connmark --mark " + markSpec(l.Mark), "-j REDIRECT --to-ports 7892"} {
		if !strings.Contains(line, want) {
			t.Errorf("nat 重定向规则缺少 %q: %s", want, line)
		}
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "ip6tables -t nat") {
			t.Errorf("禁止 IPv6 NAT: %s", c)
		}
	}

	// --- 5. Status verifies everything, including the nat hook.
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.Up() {
		t.Fatalf("混合模式接管后应为 up，实际 %s: %v", st.State, st.Detail)
	}
	if !st.V4.Nat || !st.V6.Nat {
		t.Fatalf("nat 核验标记不符: v4=%v v6=%v", st.V4.Nat, st.V6.Nat)
	}
	if !st.V4.Listener.TCP || !st.V4.Listener.UDP || st.V4.Listener.Ownership != OwnerCore {
		t.Fatalf("IPv4 监听核验不符: %+v", st.V4.Listener)
	}

	// --- 6. A second, unchanged Apply writes nothing.
	f.calls = nil
	m.ResetCounters()
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("无变化 Apply: %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("无变化时不得重建: %v", w)
	}

	// --- 7. Removal takes the nat rule away and leaves nothing behind.
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if nat := f.nat["OUTPUT"]; len(nat) != 0 {
		t.Fatalf("撤销后 nat OUTPUT 应恢复为空: %v", nat)
	}
	for _, ver := range []int{4, 6} {
		if len(f.chains[ver][ChainOut]) != 0 || len(f.chains[ver][ChainPre]) != 0 {
			t.Fatalf("撤销后 v%d 自有链应已删除", ver)
		}
	}
	if l2, _ := LoadLease(leasePath); l2 != nil {
		t.Fatalf("撤销后不应保留租约: %s", l2.Describe())
	}
}

// Scenario: the nat hook is verified against the model, so a missing, edited or
// duplicated nat rule makes the data plane unhealthy rather than "up".
func TestHybridVerifyDetectsNatDrift(t *testing.T) {
	cases := []struct {
		name   string
		break_ func(f *fakeSystem, p Params)
	}{
		{"missing", func(f *fakeSystem, p Params) {
			f.nat["OUTPUT"] = f.nat["OUTPUT"][:0]
		}},
		{"duplicate", func(f *fakeSystem, p Params) {
			f.nat["OUTPUT"] = append(f.nat["OUTPUT"], append([]string{}, p2rule(p)...))
		}},
		{"full-mask", func(f *fakeSystem, p Params) {
			// `--mark 0x10000000` is a full-mask match: semantically different
			// from 0x10000000/0x10000000, so it must not be accepted.
			r := p2rule(p)
			for i := range r {
				if r[i] == markSpec(p.Mark) {
					r[i] = p.Mark
				}
			}
			f.nat["OUTPUT"] = [][]string{r}
		}},
		{"foreign-redirect", func(f *fakeSystem, p Params) {
			f.nat["OUTPUT"] = append(f.nat["OUTPUT"],
				[]string{"-p", "tcp", "-m", "connmark", "--mark", markSpec(p.Mark), "-j", "REDIRECT", "--to-ports", strconv.Itoa(RedirectPort)})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			m, leasePath := newHybridManager(t, f)
			if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			l, _ := LoadLease(leasePath)
			tc.break_(f, l.Params())
			st, err := m.Status(ctx())
			if err != nil {
				t.Fatal(err)
			}
			if st.Up() {
				t.Fatalf("nat 规则漂移不得判为 up: %+v", st.V4)
			}
			if len(st.V4.Detail) == 0 || !strings.Contains(strings.Join(st.V4.Detail, " "), "nat") {
				t.Fatalf("细节应点名 nat: %v", st.V4.Detail)
			}
		})
	}
}

// p2rule returns the nat redirect rule arguments of a hybrid parameter set.
func p2rule(p Params) []string { return NatRule(p, 4) }

// ---------------------------------------------------------------------------
// Listener verification
// ---------------------------------------------------------------------------

// Scenario: the IPv4 TCP redirect listener must be the core's own socket on
// 127.0.0.1:7892. The legacy port 7893 is no longer required, a wildcard
// binding is not accepted, and a socket owned by another process is refused.
func TestHybridListenerVerification(t *testing.T) {
	t.Run("legacy-tproxy-listener-refused", func(t *testing.T) {
		// Only the classic 7893 TCP listener is present: hybrid needs 7892.
		f := newFake()
		m, lease := newHybridManagerWithRoot(t, f, procRoot(t, true))
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindNoListener {
			t.Fatalf("缺少 7892 监听时必须拒绝启用: %v", err)
		}
		if w := f.writeCommands(); len(w) != 0 {
			t.Fatalf("监听未就绪时不得写入: %v", w)
		}
		if !strings.Contains(strings.Join(ne.Detail, " ")+ne.Hint, "7892") {
			t.Fatalf("错误应点名 7892: %v %s", ne.Detail, ne.Hint)
		}
		if l, _ := LoadLease(lease); l != nil {
			t.Fatalf("不得留下租约: %s", l.Describe())
		}
	})

	t.Run("wildcard-redirect-listener-refused", func(t *testing.T) {
		// A 7892 listener bound to 0.0.0.0 is not proof of the redirect path:
		// REDIRECT delivers to 127.0.0.1, so the socket must be loopback bound.
		f := newFake()
		root := procRootNet(t, map[string]string{
			"net/tcp":  procTable(procRow{addr: v4Addr("0.0.0.0", RedirectPort), state: "0A", inode: fakeTCPInode}),
			"net/udp":  procTable(procRow{addr: v4Addr("127.0.0.1", TProxyPort), state: "07", inode: fakeUDPInode}),
			"net/tcp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "0A", inode: fakeTCP6Inode}),
			"net/udp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "07", inode: fakeUDP6Inode}),
		})
		m, _ := newHybridManagerWithRoot(t, f, root)
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindNoListener {
			t.Fatalf("通配地址的 7892 监听不得视为就绪: %v", err)
		}
		if w := f.writeCommands(); len(w) != 0 {
			t.Fatalf("监听未就绪时不得写入: %v", w)
		}
	})

	t.Run("foreign-redirect-listener-refused", func(t *testing.T) {
		f := newFake()
		root := procRootNet(t, map[string]string{
			// 7892 belongs to another process (inode not in the core's fd table).
			"net/tcp":  procTable(procRow{addr: v4Addr("127.0.0.1", RedirectPort), state: "0A", inode: "9999"}),
			"net/udp":  procTable(procRow{addr: v4Addr("127.0.0.1", TProxyPort), state: "07", inode: fakeUDPInode}),
			"net/tcp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "0A", inode: fakeTCP6Inode}),
			"net/udp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "07", inode: fakeUDP6Inode}),
		})
		m, _ := newHybridManagerWithRoot(t, f, root)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
			t.Fatal("外部进程占用 7892 时不得启用")
		}
		if w := f.writeCommands(); len(w) != 0 {
			t.Fatalf("监听归属不明时不得写入: %v", w)
		}
	})

	t.Run("status-reports-wrong-port", func(t *testing.T) {
		// Commit with the correct layout, then verify with a proc tree whose TCP
		// listener is still the legacy 7893: the lease's mode, not the manager's
		// configuration, decides what must be listening.
		f := newFake()
		m, lease := newHybridManager(t, f)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		bad, _ := newHybridManagerWithRoot(t, f, procRoot(t, true))
		bad.leasePath = lease
		st, err := bad.Status(ctx())
		if err != nil {
			t.Fatal(err)
		}
		if st.Up() {
			t.Fatal("7892 监听缺失时不得判为 up")
		}
		detail := strings.Join(st.V4.Detail, " ")
		if !strings.Contains(detail, "7892") {
			t.Fatalf("细节应点名 7892: %s", detail)
		}
		if bad.OwnedReady(true, true) {
			t.Fatal("监听归属核验不得通过")
		}
	})

	t.Run("legacy-mode-ignores-redirect-port", func(t *testing.T) {
		// The classic layout keeps requiring 7893 and must not accept a 7892
		// listener as its TCP proof.
		f := newFake()
		root := procRootNet(t, map[string]string{
			"net/tcp":  procTable(procRow{addr: v4Addr("127.0.0.1", RedirectPort), state: "0A", inode: fakeTCPInode}),
			"net/udp":  procTable(procRow{addr: v4Addr("127.0.0.1", TProxyPort), state: "07", inode: fakeUDPInode}),
			"net/tcp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "0A", inode: fakeTCP6Inode}),
			"net/udp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "07", inode: fakeUDP6Inode}),
		})
		lease := filepath.Join(t.TempDir(), "l.json")
		m := New(Options{Exec: f, LeasePath: lease, ProcRoot: root,
			CorePID: func() int { return fakeCorePID }, CoreStart: func() uint64 { return fakeCoreTicks }})
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindNoListener {
			t.Fatalf("旧模式仍必须要求 7893 TCP 监听: %v", err)
		}
	})
}

// ---------------------------------------------------------------------------
// Scope, lock failure, nat failure
// ---------------------------------------------------------------------------

// Scenario: uid scope in hybrid mode. The scope model is unchanged (one
// positive jump per managed UID plus a final RETURN); the nat hook is still the
// single global rule, and the connmark it matches is only ever written for the
// selected UIDs because NSB_OUT is reachable only through NSB_UID.
func TestHybridUIDScope(t *testing.T) {
	f := newFake()
	m, leasePath := newHybridManager(t, f)
	scope := Scope{Kind: ScopeUID, UIDs: []int{10001, 10002}}
	if err := m.Apply(ctx(), scope); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, err := LoadLease(leasePath)
	if err != nil || l == nil {
		t.Fatalf("租约缺失: %v", err)
	}
	if !l.Hybrid || !l.Owns("4UID") || !l.Owns(natLeaseKey) {
		t.Fatalf("分应用混合租约所有权不符: %s", l.Describe())
	}
	uidRules := f.chains[4][ChainUID]
	if len(uidRules) != 3 || ruleIndex(uidRules, "--uid-owner 10001 -j "+ChainOut) != 0 ||
		ruleIndex(uidRules, "--uid-owner 10002 -j "+ChainOut) != 1 || ruleIndex(uidRules, "-j RETURN") != 2 {
		t.Fatalf("NSB_UID 分发链不符: %v", uidRules)
	}
	if ruleIndex(f.chains[4]["OUTPUT"], "-p tcp -j "+ChainUID) < 0 {
		t.Fatalf("OUTPUT 应跳到 %s: %v", ChainUID, f.chains[4]["OUTPUT"])
	}
	if nat := f.nat["OUTPUT"]; len(nat) != 1 {
		t.Fatalf("nat OUTPUT 应有 1 条规则: %v", nat)
	}
	// The nat rule itself carries no UID filter: the classification chain is the
	// single place that decides, so the connmark is the proof of scope.
	for _, tok := range f.nat["OUTPUT"][0] {
		if tok == "--uid-owner" {
			t.Fatalf("nat 规则不应自行复制 UID 过滤: %v", f.nat["OUTPUT"][0])
		}
	}
	st, err := m.Status(ctx())
	if err != nil || !st.Up() {
		t.Fatalf("分应用混合模式应为 up: %v %+v", err, st)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if len(f.nat["OUTPUT"]) != 0 {
		t.Fatalf("撤销后 nat 应清空: %v", f.nat["OUTPUT"])
	}
	if _, ok := f.chains[4][ChainUID]; ok {
		t.Fatal("撤销后不应保留 NSB_UID")
	}
}

// Scenario: the xtables lock is still held when the nat hook is written. The
// whole increment is rolled back and reported as a retryable unknown.
func TestHybridLockTimeoutOnNatHook(t *testing.T) {
	f := newFake()
	m, leasePath := newHybridManager(t, f)
	key := natHookKey(hybridParams("0x10000000"))
	f.lockOn[key] = true
	err := m.Apply(ctx(), Scope{Kind: ScopeAll})
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindUnknown || !ne.Retryable {
		t.Fatalf("锁超时必须报可重试的 unknown: %v", err)
	}
	if !isLockTimeoutErr(err) && !strings.Contains(strings.Join(ne.Detail, " "), lockMarker) {
		t.Fatalf("应说明 xtables 锁等待超时: %v", ne.Detail)
	}
	if l, _ := LoadLease(leasePath); l != nil {
		t.Fatalf("锁超时不得留下租约: %s", l.Describe())
	}
	for _, ver := range []int{4, 6} {
		for _, chain := range []string{ChainOut, ChainPre, ChainUID} {
			if _, ok := f.chains[ver][chain]; ok {
				t.Fatalf("回退后 v%d 不应保留 %s", ver, chain)
			}
		}
	}
	if len(f.nat["OUTPUT"]) != 0 {
		t.Fatalf("锁超时后 nat OUTPUT 必须为空: %v", f.nat["OUTPUT"])
	}
	// Retry succeeds once the lock is free.
	delete(f.lockOn, key)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("重试 Apply: %v", err)
	}
	if st, err := m.Status(ctx()); err != nil || !st.Up() {
		t.Fatalf("重试后应为 up: %v %+v", err, st)
	}
}

// Scenario: the nat write fails outright. The increment is rolled back to
// nothing, and hybrid mode is never silently replaced by the classic layout.
func TestHybridNatWriteFailureRollsBackWithoutFallback(t *testing.T) {
	f := newFake()
	m, leasePath := newHybridManager(t, f)
	f.writeFail = "-t nat -I " + NatHookChain
	err := m.Apply(ctx(), Scope{Kind: ScopeAll})
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindIO {
		t.Fatalf("nat 写入失败应报 io: %v", err)
	}
	if l, _ := LoadLease(leasePath); l != nil {
		t.Fatalf("回退后不得保留租约: %s", l.Describe())
	}
	for _, ver := range []int{4, 6} {
		for _, chain := range []string{ChainOut, ChainPre} {
			if _, ok := f.chains[ver][chain]; ok {
				t.Fatalf("回退后 v%d 不应保留 %s", ver, chain)
			}
		}
	}
	if len(f.nat["OUTPUT"]) != 0 {
		t.Fatalf("回退后 nat OUTPUT 必须为空: %v", f.nat["OUTPUT"])
	}
	// No rule of the classic layout may have been left behind by the failure.
	for _, c := range f.chains[4]["PREROUTING"] {
		if strings.Contains(strings.Join(c, " "), ChainPre) {
			t.Fatalf("回退后不得残留在 PREROUTING 跳转: %v", c)
		}
	}
	for _, c := range f.writeCommands() {
		if strings.Contains(c, "--on-ip "+TProxyOnIP[4]) && strings.Contains(c, " -p tcp ") && strings.Contains(c, "TPROXY") {
			t.Fatalf("nat 失败不得自动回退成 IPv4 TCP TPROXY: %s", c)
		}
	}
	// A clean retry installs hybrid mode (there is no downgrade path).
	f.writeFail = ""
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("重试 Apply: %v", err)
	}
	l, _ := LoadLease(leasePath)
	if l == nil || !l.Hybrid {
		t.Fatalf("重试后必须是混合模式租约: %v", l)
	}
}

// ---------------------------------------------------------------------------
// nat preflight: three states, conflicts, mark isolation
// ---------------------------------------------------------------------------

// Scenario: the nat preflight is three-state. A missing nat/REDIRECT capability
// or a foreign redirect into our port is a conflict, an unreadable nat table is
// unknown, and in both cases nothing at all is written.
func TestHybridNatPreflight(t *testing.T) {
	t.Run("no-redirect-support", func(t *testing.T) {
		f := newFake()
		f.noRedirect = true
		m, lease := newHybridManager(t, f)
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindConflict {
			t.Fatalf("缺少 REDIRECT 支持必须报冲突: %v", err)
		}
		if !strings.Contains(strings.Join(ne.Detail, " "), "--to-ports") {
			t.Fatalf("细节应说明缺少 --to-ports: %v", ne.Detail)
		}
		if w := f.writeCommands(); len(w) != 0 {
			t.Fatalf("预检冲突时不得写入: %v", w)
		}
		if l, _ := LoadLease(lease); l != nil {
			t.Fatal("预检冲突不得写租约")
		}
	})

	t.Run("nat-read-failure", func(t *testing.T) {
		f := newFake()
		f.failOn["iptables -t nat -S"] = 1
		m, _ := newHybridManager(t, f)
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindUnknown || !ne.Retryable {
			t.Fatalf("nat 读取失败必须报可重试 unknown: %v", err)
		}
		if w := f.writeCommands(); len(w) != 0 {
			t.Fatalf("查询失败时不得写入: %v", w)
		}
	})

	t.Run("foreign-redirect-to-our-port", func(t *testing.T) {
		f := newFake()
		f.nat["OUTPUT"] = append(f.nat["OUTPUT"],
			[]string{"-p", "tcp", "-j", "REDIRECT", "--to-ports", strconv.Itoa(RedirectPort)})
		m, _ := newHybridManager(t, f)
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindConflict {
			t.Fatalf("端口被其它 REDIRECT 占用必须报冲突: %v", err)
		}
		if !strings.Contains(strings.Join(ne.Detail, " "), "7892") {
			t.Fatalf("细节应点名 7892: %v", ne.Detail)
		}
		if w := f.writeCommands(); len(w) != 0 {
			t.Fatalf("冲突时不得写入: %v", w)
		}
	})

	t.Run("nat-user-chain-residue", func(t *testing.T) {
		f := newFake()
		f.nat["NSB_NAT"] = nil
		m, _ := newHybridManager(t, f)
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindConflict {
			t.Fatalf("nat 表未知自有链必须报冲突: %v", err)
		}
		if w := f.writeCommands(); len(w) != 0 {
			t.Fatalf("冲突时不得写入: %v", w)
		}
	})
}

// Scenario: the bit used as connmark is chosen so that no foreign rule writes
// or matches it — in RPDB, in the mangle chains reachable from OUTPUT, or in
// the nat table. Another module's nat rule matching 0x10000000 must push the
// choice to the next candidate instead of being shared.
func TestHybridPreflightAvoidsForeignNatConnmarkBit(t *testing.T) {
	f := newFake()
	// Another module redirects connections it marks with 0x10000000 to its own
	// port: neither writing nor matching that bit may be shared with it.
	f.nat["OUTPUT"] = append(f.nat["OUTPUT"],
		[]string{"-p", "tcp", "-m", "connmark", "--mark", "0x10000000/0x10000000", "-j", "REDIRECT", "--to-ports", "1080"})
	m, leasePath := newHybridManager(t, f)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, err := LoadLease(leasePath)
	if err != nil || l == nil {
		t.Fatalf("租约缺失: %v", err)
	}
	if l.Mark != "0x20000000" {
		t.Fatalf("被其它 nat 规则匹配的 connmark 位不得复用，实际 %s", l.Mark)
	}
	natLine := strings.Join(f.nat["OUTPUT"][0], " ")
	if !strings.Contains(natLine, markSpec("0x20000000")) {
		t.Fatalf("nat 重定向规则应使用新选定位: %s", natLine)
	}
	// The foreign rule is untouched.
	if len(f.nat["OUTPUT"]) != 2 || strings.Join(f.nat["OUTPUT"][1], " ") !=
		"-p tcp -m connmark --mark 0x10000000/0x10000000 -j REDIRECT --to-ports 1080" {
		t.Fatalf("不得改动其它模块的 nat 规则: %v", f.nat["OUTPUT"])
	}
	if st, err := m.Status(ctx()); err != nil || !st.Up() {
		t.Fatalf("应为 up: %v %+v", err, st)
	}
}

// Scenario: the same isolation applies to a packet-mark/connmark match in a
// foreign mangle chain reachable from OUTPUT.
func TestHybridPreflightAvoidsForeignMangleMatchBit(t *testing.T) {
	f := newFake()
	f.chains[4]["OTHER"] = [][]string{
		{"-m", "connmark", "--mark", "0x10000000/0x10000000", "-j", "ACCEPT"},
	}
	f.chains[4]["OUTPUT"] = [][]string{{"-p", "udp", "-j", "OTHER"}}
	m, leasePath := newHybridManager(t, f)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, _ := LoadLease(leasePath)
	if l == nil || l.Mark != "0x20000000" {
		t.Fatalf("被其它链匹配的 connmark 位不得复用: %v", l)
	}
	// A second, unchanged Apply must not rotate the bit again.
	f.calls = nil
	m.ResetCounters()
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("无变化 Apply: %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("无变化时不得重建: %v", w)
	}
	l2, _ := LoadLease(leasePath)
	if l2.Mark != l.Mark {
		t.Fatalf("无变化时不得更换 mark: %s -> %s", l.Mark, l2.Mark)
	}
}

// ---------------------------------------------------------------------------
// Lease compatibility and mode switching
// ---------------------------------------------------------------------------

// Scenario: a lease written by the classic mode (no hybrid key at all) stays
// byte-compatible: the field is omitted when false, so the payload and the
// checksum of an old summary still validate. Applying hybrid on top of it is a
// safe upgrade: the old layout is torn down through its own lease first.
func TestLegacyLeaseSummaryUnchangedAndUpgradesToHybrid(t *testing.T) {
	f := newFake()
	mLegacy, leasePath := newTestManager(t, f, true)
	if err := mLegacy.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply legacy: %v", err)
	}
	raw, err := os.ReadFile(leasePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "hybrid") {
		t.Fatalf("旧模式租约不应写入 hybrid 字段: %s", raw)
	}
	// The on-disk document parses into the exact legacy payload: same keys, same
	// checksum after a round trip.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if _, exists := doc["hybrid"]; exists {
		t.Fatal("omitempty 未生效: 旧租约多出 hybrid 字段")
	}
	l0, err := LoadLease(leasePath)
	if err != nil || l0 == nil || l0.Hybrid {
		t.Fatalf("旧租约必须可读且模式为旧模式: %v %v", l0, err)
	}
	if st, err := mLegacy.Status(ctx()); err != nil || !st.Up() {
		t.Fatalf("旧租约应判为 up: %v %+v", err, st)
	}
	if !mLegacy.OwnedReady(true, true) {
		t.Fatal("旧模式监听核验不得受混合模式影响")
	}

	// Upgrade: a hybrid manager rebuilding on top of the legacy lease.
	f.calls = nil
	f.writes = nil
	mHybrid, _ := newHybridManager(t, f)
	mHybrid.leasePath = leasePath
	if err := mHybrid.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("升级 Apply: %v", err)
	}
	l1, err := LoadLease(leasePath)
	if err != nil || l1 == nil || !l1.Hybrid || !l1.Owns(natLeaseKey) {
		t.Fatalf("升级后租约应为混合模式: %v %v", l1, err)
	}
	if l1.Model != LeaseModel {
		t.Fatalf("升级不应改变规则模型: %d", l1.Model)
	}
	// The legacy hooks were removed before the new ones were inserted.
	writes := strings.Join(f.writeCommands(), "\n")
	if !strings.Contains(writes, "-D OUTPUT -p tcp -j "+ChainOut) || !strings.Contains(writes, "-D OUTPUT -p udp -j "+ChainOut) {
		t.Fatalf("升级必须先撤销旧模式挂载: %s", writes)
	}
	if strings.Contains(writes, "-F OUTPUT") || strings.Contains(writes, "-F PREROUTING") {
		t.Fatalf("升级不得清理系统链: %s", writes)
	}
	if _, ok := f.chains[4]["OUTPUT"]; !ok {
		t.Fatal("OUTPUT 链必须保留")
	}
	if len(f.chains[4][ChainPre]) != 1 || ruleIndex(f.chains[4][ChainPre], "-p udp") < 0 {
		t.Fatalf("升级后 IPv4 NSB_PRE 应只剩 UDP: %v", f.chains[4][ChainPre])
	}
	if st, err := mHybrid.Status(ctx()); err != nil || !st.Up() {
		t.Fatalf("升级后应为 up: %v %+v", err, st)
	}
	// No legacy residue: the v4 OUTPUT jump is the only one, and the nat hook
	// exists exactly once.
	if n := len(f.chains[4]["OUTPUT"]); n != 2 {
		t.Fatalf("IPv4 OUTPUT 应只有 2 条跳转: %v", f.chains[4]["OUTPUT"])
	}
	if n := len(f.nat["OUTPUT"]); n != 1 {
		t.Fatalf("nat OUTPUT 应只有 1 条规则: %v", f.nat["OUTPUT"])
	}
}

// Scenario: the lease, not the manager's configuration, drives verification and
// teardown. A hybrid lease inspected by a classic manager is still checked
// against its nat hook, and re-applying the classic mode tears the hybrid
// layout down completely (nat rule included) before rebuilding.
func TestHybridLeaseDrivesVerificationAndDowngrade(t *testing.T) {
	f := newFake()
	mHybrid, leasePath := newHybridManager(t, f)
	if err := mHybrid.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply hybrid: %v", err)
	}
	// A manager whose configuration is the classic layout, inspecting a lease
	// that records hybrid mode. Its core already listens on both sockets, so the
	// only reason the sockets match is the lease's own mode record.
	mLegacy, _ := newHybridManagerWithRoot(t, f, procRootBoth(t))
	mLegacy.hybrid = false
	mLegacy.leasePath = leasePath
	st, err := mLegacy.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() {
		t.Fatalf("同一租约在旧模式配置下核验结果应一致: %+v %v", st, st.Detail)
	}
	// Drop the nat rule behind the manager's back: verification must notice even
	// though the inspecting manager is not configured for hybrid mode.
	f.nat["OUTPUT"] = f.nat["OUTPUT"][:0]
	st, err = mLegacy.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if st.Up() {
		t.Fatal("租约记录混合模式时缺失 nat 规则不得判为 up")
	}

	// Switching back to the classic layout: full rebuild, nat rule removed, no
	// residue (the legacy layout has no IPv4 TCP TPROXY either).
	if err := mLegacy.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("降级 Apply: %v", err)
	}
	l, _ := LoadLease(leasePath)
	if l == nil || l.Hybrid || l.Owns(natLeaseKey) {
		t.Fatalf("降级后租约为旧模式: %v", l)
	}
	if len(f.nat["OUTPUT"]) != 0 {
		t.Fatalf("降级后 nat OUTPUT 必须为空: %v", f.nat["OUTPUT"])
	}
	if ruleIndex(f.chains[4][ChainPre], "-p tcp") < 0 {
		t.Fatalf("降级后 IPv4 应恢复 TCP TPROXY: %v", f.chains[4][ChainPre])
	}
	if st, err := mLegacy.Status(ctx()); err != nil || !st.Up() {
		t.Fatalf("降级后应为 up: %v %+v", err, st)
	}
}

// Scenario: a corrupt or inconsistent hybrid record is refused instead of
// guessed: the nat item without the mode, and the mode without IPv4.
func TestHybridLeaseValidation(t *testing.T) {
	base := func() *Lease {
		l := &Lease{Version: LeaseVersion, Model: LeaseModel, State: LeaseActive,
			Mark: "0x10000000", Table: 7100, Pref: PrefMin, Port: TProxyPort,
			V4: true, V6: false, Scope: Scope{Kind: ScopeAll}, Owned: []string{"4OUT"}}
		if err := l.Sign(); err != nil {
			t.Fatal(err)
		}
		return l
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("前置条件失败: %v", err)
	}
	natWithoutMode := base()
	natWithoutMode.Owned = []string{"4OUT", natLeaseKey}
	if err := natWithoutMode.Sign(); err != nil {
		t.Fatal(err)
	}
	if err := natWithoutMode.Validate(); err == nil {
		t.Fatal("未声明混合模式却记录 nat 所有权必须被拒绝")
	}
	modeWithoutV4 := base()
	modeWithoutV4.V4 = false
	modeWithoutV4.Owned = []string{"6OUT"}
	modeWithoutV4.V6 = true
	modeWithoutV4.Hybrid = true
	if err := modeWithoutV4.Sign(); err != nil {
		t.Fatal(err)
	}
	if err := modeWithoutV4.Validate(); err == nil {
		t.Fatal("混合模式缺少 IPv4 必须被拒绝")
	}
	ok := base()
	ok.Hybrid = true
	ok.Owned = []string{"4OUT", natLeaseKey}
	if err := ok.Sign(); err != nil {
		t.Fatal(err)
	}
	if err := ok.Validate(); err != nil {
		t.Fatalf("一致的混合租约必须合法: %v", err)
	}
}

// ---------------------------------------------------------------------------
// No-lease residue detection and no residue teardown
// ---------------------------------------------------------------------------

// Scenario: without a lease nothing is deleted, but a leftover nat redirect is
// reported as an orphan; with a lease the nat rule is removed exactly and
// nothing else is touched.
func TestHybridNoLeaseNatResidue(t *testing.T) {
	f := newFake()
	m, leasePath := newHybridManager(t, f)
	// A stale redirect into our port with no lease to prove ownership.
	f.nat["OUTPUT"] = append(f.nat["OUTPUT"],
		[]string{"-p", "tcp", "-m", "connmark", "--mark", "0x10000000/0x10000000", "-j", "REDIRECT", "--to-ports", strconv.Itoa(RedirectPort)})
	err := m.Remove(ctx())
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindOrphan || ne.Retryable {
		t.Fatalf("无租约的 nat 残留必须报不可重试的 orphan: %v", err)
	}
	if !strings.Contains(strings.Join(ne.Detail, " "), "nat") {
		t.Fatalf("细节应点名 nat: %v", ne.Detail)
	}
	if len(f.nat["OUTPUT"]) != 1 {
		t.Fatalf("无租约不得删除 nat 规则: %v", f.nat["OUTPUT"])
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("无租约时不得写入: %v", w)
	}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if st.Up() || st.State != "orphan" {
		t.Fatalf("无租约 nat 残留应报 orphan，实际 %s: %v", st.State, st.Detail)
	}

	// A clean system with no lease and no residue stops cleanly.
	f2 := newFake()
	m2, _ := newHybridManager(t, f2)
	if err := m2.Remove(ctx()); err != nil {
		t.Fatalf("无残留时 Remove 应成功: %v", err)
	}
	if l, _ := LoadLease(leasePath); l != nil {
		t.Fatalf("不应存在租约: %s", l.Describe())
	}

	// An unreadable nat table makes absence unprovable.
	f3 := newFake()
	f3.failOn["iptables -t nat -S"] = 1
	m3, _ := newHybridManager(t, f3)
	err = m3.Remove(ctx())
	ne, ok = err.(*Error)
	if !ok || ne.Kind != KindUnknown || !ne.Retryable {
		t.Fatalf("无租约且 nat 不可读必须报 unknown: %v", err)
	}
}

// Scenario: real `iptables -S` output prints the implicit "-m tcp" match, the
// conntrack state in its own order and an explicit value/mask pair. The
// read-back must accept exactly that form and reject a semantically different
// one (a full-mask mark).
func TestHybridRealPrintRoundTrip(t *testing.T) {
	f := newFake()
	f.realPrint = true
	m, leasePath := newHybridManager(t, f)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if st, err := m.Status(ctx()); err != nil || !st.Up() {
		t.Fatalf("真实打印格式下应为 up: %v %+v %v", err, st, st.V4.Detail)
	}
	l, _ := LoadLease(leasePath)
	// The printed line carries "-m tcp" right after "-p tcp": it is the same
	// rule, not a drift.
	printed := f.printRule(NatRule(Params{Mark: l.Mark, Hybrid: true}, 4))
	if ruleIndex([][]string{printed}, "-m tcp") < 0 {
		t.Fatalf("前置条件失败：真实打印应含隐式 -m tcp: %v", printed)
	}
	if normalizeRule(ruleLine(NatHookChain, printed)) != normalizeRule(NatHookLine(l.Params(), 4)) {
		t.Fatalf("真实打印与模型不一致: %v", printed)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if len(f.nat["OUTPUT"]) != 0 {
		t.Fatalf("撤销后 nat 应为空: %v", f.nat["OUTPUT"])
	}
}

// Scenario: a hybrid lease whose scope changes is rebuilt through its own
// lease: the nat rule is withdrawn with the old layout and written again with
// the new one, so the nat table never holds two redirects and nothing of the
// old scope survives.
func TestHybridScopeChangeRebuildsNatExactly(t *testing.T) {
	f := newFake()
	m, leasePath := newHybridManager(t, f)
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001}}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	f.calls = nil
	m.ResetCounters()
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10002}}); err != nil {
		t.Fatalf("改范围 Apply: %v", err)
	}
	writes := f.writeCommands()
	natDeletes, natInserts := 0, 0
	for _, w := range writes {
		switch {
		case strings.Contains(w, "-t nat -D "+NatHookChain):
			natDeletes++
		case strings.Contains(w, "-t nat -I "+NatHookChain):
			natInserts++
		case strings.Contains(w, "-F ") && !strings.Contains(w, "-F NSB_"):
			t.Fatalf("改范围不得清理系统链: %s", w)
		}
	}
	if natDeletes != 1 || natInserts != 1 {
		t.Fatalf("改范围应刚好撤销并重写一次 nat 规则: del=%d ins=%d %v", natDeletes, natInserts, writes)
	}
	if len(f.nat["OUTPUT"]) != 1 {
		t.Fatalf("nat OUTPUT 必须只剩 1 条规则: %v", f.nat["OUTPUT"])
	}
	if ruleIndex(f.chains[4][ChainUID], "--uid-owner 10001") >= 0 || ruleIndex(f.chains[4][ChainUID], "--uid-owner 10002") < 0 {
		t.Fatalf("范围应只保留新 UID: %v", f.chains[4][ChainUID])
	}
	l, _ := LoadLease(leasePath)
	if l == nil || !l.Hybrid || !l.Owns(natLeaseKey) || !equalInts(l.Scope.UIDs, []int{10002}) {
		t.Fatalf("租约应为新范围的混合模式: %v", l)
	}
	if st, err := m.Status(ctx()); err != nil || !st.Up() {
		t.Fatalf("改范围后应为 up: %v %+v", err, st)
	}
}

// Scenario: a LAN change in hybrid mode stays incremental. Only the dynamic LAN
// exception block of NSB_OUT is rewritten: no hook, no nat rule and no chain is
// touched, and the hybrid tail keeps its shape.
func TestHybridLANIncrementTouchesOnlyTheLANBlock(t *testing.T) {
	f := newFake()
	m, leasePath := newHybridManager(t, f)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	f.addrOut[4] = "1: lo    inet 127.0.0.1/8 scope host lo\n" +
		"2: wlan0    inet 192.168.2.5/24 brd 192.168.2.255 scope global wlan0\n"
	f.calls = nil
	m.ResetCounters()
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("换网段 Apply: %v", err)
	}
	writes := f.writeCommands()
	if len(writes) != 2 {
		t.Fatalf("换网段应只写 2 条命令（插入新例外、删除旧例外），实际 %d: %v", len(writes), writes)
	}
	if !strings.Contains(writes[0], "iptables -t mangle -I "+ChainOut+" ") ||
		!strings.Contains(writes[1], "iptables -t mangle -D "+ChainOut+" -d 192.168.1.0/24 -j RETURN") {
		t.Fatalf("写入应只有 LAN 例外增量: %v", writes)
	}
	for _, w := range writes {
		if strings.Contains(w, "-t nat") {
			t.Fatalf("换网段不得触碰 nat: %s", w)
		}
	}
	out4 := f.chains[4][ChainOut]
	if ruleIndex(out4, "-d 192.168.2.0/24") < 0 || ruleIndex(out4, "-d 192.168.1.0/24") >= 0 {
		t.Fatalf("IPv4 LAN 例外未更新: %v", out4)
	}
	if ruleIndex(out4, "-p udp -m conntrack --ctstate NEW -j CONNMARK") < 0 ||
		ruleIndex(out4, "-p tcp -m conntrack --ctstate NEW -j CONNMARK") < 0 {
		t.Fatalf("混合尾部规则必须保持: %v", out4)
	}
	if len(f.nat["OUTPUT"]) != 1 {
		t.Fatalf("nat 规则不得被改写: %v", f.nat["OUTPUT"])
	}
	l, _ := LoadLease(leasePath)
	if l == nil || !l.Hybrid || l.LAN4[0] != "192.168.2.0/24" {
		t.Fatalf("租约应记录新网段且保持混合模式: %v", l)
	}
	if st, err := m.Status(ctx()); err != nil || !st.Up() {
		t.Fatalf("换网段后应为 up: %v %+v", err, st)
	}
}
