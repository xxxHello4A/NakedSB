package netrules

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// procRootV6Off builds a fake proc tree for a kernel without IPv6. The sysctl
// switch is gone and the protocol table lists IPv4 protocols only, which is the
// positive evidence stack.IPv6 needs to answer "no IPv6" (a missing file alone
// is never read as "disabled").
func procRootV6Off(t *testing.T) string {
	t.Helper()
	root := procRoot(t, true)
	if err := removeFile(root, "sys/net/ipv6/conf/all/disable_ipv6"); err != nil {
		t.Fatal(err)
	}
	if err := removeFile(root, "net/tcp6"); err != nil {
		t.Fatal(err)
	}
	if err := removeFile(root, "net/udp6"); err != nil {
		t.Fatal(err)
	}
	protocols := "protocol  size sockets  memory press maxhdr  slab module     cl co di ac io in de sh ss gs se re sp bi br ha uh gp em\n" +
		"TCP       2    0        -1   10     0        0   kernel     y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y\n" +
		"UDP       2    0        -1   10     0        0   kernel     y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y  y\n"
	if err := writeFile(root, "net/protocols", protocols); err != nil {
		t.Fatal(err)
	}
	return root
}

// procRootV6Unknown builds a fake proc tree where the IPv6 capability cannot be
// decided at all: no sysctl switch, no address table, no protocol table.
func procRootV6Unknown(t *testing.T) string {
	t.Helper()
	root := procRoot(t, true)
	if err := removeFile(root, "sys/net/ipv6/conf/all/disable_ipv6"); err != nil {
		t.Fatal(err)
	}
	return root
}

// newManagerAt builds a Manager over the given fake system, lease path and proc
// root with the standard core identity hooks.
func newManagerAt(t *testing.T, f *fakeSystem, lease, root string) *Manager {
	t.Helper()
	return New(Options{
		Exec: f, LeasePath: lease, ProcRoot: root,
		CorePID:   func() int { return fakeCorePID },
		CoreStart: func() uint64 { return fakeCoreTicks },
	})
}

// legacyUIDLease writes a lease in the retired uid layout (no model stamp, no
// NSB_UID ownership) and returns its path.
func legacyUIDLease(t *testing.T) (string, *Lease) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "netrules-lease.json")
	l := &Lease{
		Version: LeaseVersion, State: LeaseActive,
		Mark: "0x10000000", Table: 7100, Pref: PrefMin, Port: TProxyPort,
		V4: true, V6: true, Scope: Scope{Kind: ScopeUID, UIDs: []int{10001, 10002}},
		CoreStartTicks: fakeCoreTicks,
		Owned:          []string{"4OUT", "4PRE", "4OUTTCP", "4OUTUDP", "4PREHOOK", "4RULE", "4ROUTE", "6OUT", "6PRE", "6OUTTCP", "6OUTUDP", "6PREHOOK", "6RULE", "6ROUTE"},
	}
	if err := l.Save(path); err != nil {
		t.Fatal(err)
	}
	return path, l
}

// ---------------------------------------------------------------------------
// 1. Real xtables calls carry the lock-wait guard uniformly, ip never does.
// ---------------------------------------------------------------------------

func TestXtablesArgsLockGuard(t *testing.T) {
	in := []string{"-t", "mangle", "-S"}
	got := XtablesArgs("iptables", in)
	if len(got) != len(in)+2 || got[0] != "-w" || got[1] != XtablesLockWait {
		t.Fatalf("iptables 应统一加 -w %s: %v", XtablesLockWait, got)
	}
	if strings.Join(got[2:], " ") != strings.Join(in, " ") {
		t.Fatalf("原始参数被改动: %v", got)
	}
	if XtablesLockWait != "5" {
		t.Fatalf("锁等待应为 5 秒，实际 %q", XtablesLockWait)
	}
	if g6 := XtablesArgs("ip6tables", in); len(g6) != len(in)+2 || g6[0] != "-w" {
		t.Fatalf("ip6tables 也必须加 -w: %v", g6)
	}
	// ip never takes the xtables lock: it must be passed through untouched.
	for _, a := range [][]string{{"-4", "rule", "show"}, {"-6", "route", "show", "table", "7100"}, {"-4", "-o", "addr", "show"}} {
		if got := XtablesArgs("ip", a); strings.Join(got, " ") != strings.Join(a, " ") {
			t.Fatalf("ip 不得被加 -w: %v", got)
		}
	}
	// The guard is never duplicated.
	once := XtablesArgs("iptables", in)
	if twice := XtablesArgs("iptables", once); strings.Join(twice, " ") != strings.Join(once, " ") {
		t.Fatalf("-w 被重复添加: %v", twice)
	}
	if !strings.Contains(XtablesArgs("iptables", in)[0], "-w") {
		t.Fatal("guard 缺失")
	}
}

// Every command the manager actually executed must follow the rule: xtables
// with -w 5, ip without it. The check covers probe, apply, status and remove.
func TestRealArgvAlwaysCarriesLockWait(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	if _, err := m.Probe(ctx()); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001, 10002}}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := m.Status(ctx()); err != nil {
		t.Fatalf("Status: %v", err)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	raw := f.rawCallsLocked()
	if len(raw) < 30 {
		t.Fatalf("前置条件失败：命令数过少 %d", len(raw))
	}
	xt, ip := 0, 0
	for _, line := range raw {
		switch {
		case strings.HasPrefix(line, "iptables "), strings.HasPrefix(line, "ip6tables "):
			xt++
			parts := strings.Fields(line)
			if len(parts) < 3 || parts[1] != "-w" || parts[2] != XtablesLockWait {
				t.Fatalf("xtables 调用缺少 -w %s: %s", XtablesLockWait, line)
			}
		case strings.HasPrefix(line, "ip "):
			ip++
			if strings.Contains(line, " -w ") || strings.HasPrefix(line, "ip -w") {
				t.Fatalf("ip 调用不得带 -w: %s", line)
			}
		default:
			t.Fatalf("未知命令: %s", line)
		}
	}
	if xt == 0 || ip == 0 {
		t.Fatalf("应同时出现 xtables 与 ip 调用: xt=%d ip=%d", xt, ip)
	}
	// The write journal records the real argv, guard included.
	for _, line := range m.WriteLog() {
		if strings.HasPrefix(line, "iptables ") || strings.HasPrefix(line, "ip6tables ") {
			parts := strings.Fields(line)
			if len(parts) < 3 || parts[1] != "-w" || parts[2] != XtablesLockWait {
				t.Fatalf("写日志缺少 -w %s: %s", XtablesLockWait, line)
			}
		}
	}
	if l, _ := LoadLease(lease); l != nil {
		t.Fatalf("撤销后不应留下租约: %s", l.Describe())
	}
}

// A lock timeout (exit code 4) must be refused, never treated as success and
// never silently skipped.
func TestLockTimeoutIsRefused(t *testing.T) {
	t.Run("probe-read", func(t *testing.T) {
		f := newFake()
		m, lease := newTestManager(t, f, true)
		f.lockOn["iptables -t mangle -S"] = true
		p, err := m.Probe(ctx())
		if err != nil {
			t.Fatalf("Probe 不应返回传输错误: %v", err)
		}
		if p.State != "unknown" || len(p.Unknown) == 0 {
			t.Fatalf("锁超时必须判为 unknown: %+v", p)
		}
		if !strings.Contains(strings.Join(p.Unknown, " "), lockMarker) {
			t.Fatalf("预检原因应说明锁等待超时: %v", p.Unknown)
		}
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
			t.Fatal("锁超时时 Apply 不得成功")
		} else if ne, ok := err.(*Error); !ok || ne.Kind != KindUnknown || !ne.Retryable {
			t.Fatalf("锁超时应为可重试的 unknown，实际 %v", err)
		}
		if w := f.writeCommands(); len(w) != 0 {
			t.Fatalf("锁超时不得写入: %v", w)
		}
		if l, _ := LoadLease(lease); l != nil {
			t.Fatalf("锁超时不得留下租约: %s", l.Describe())
		}
	})

	t.Run("commit-rollback", func(t *testing.T) {
		f := newFake()
		m, lease := newTestManager(t, f, true)
		// The lock is lost exactly when the NSB_PRE chain is about to be created.
		f.lockOn["iptables -t mangle -N "+ChainPre] = true
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		if err == nil {
			t.Fatal("提交期间锁超时必须失败")
		}
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindUnknown || !ne.Retryable {
			t.Fatalf("锁超时应报可重试的 unknown，实际 %v", err)
		}
		if !strings.Contains(ne.Cause, "xtables 锁") {
			t.Fatalf("原因应指明 xtables 锁: %s", ne.Cause)
		}
		if l, _ := LoadLease(lease); l != nil {
			t.Fatalf("回退后不应保留租约: %s", l.Describe())
		}
		if _, ok := f.chains[4][ChainOut]; ok {
			t.Fatal("回退后 NSB_OUT 应已删除")
		}
		if len(f.chains[4]["OUTPUT"]) != 0 || len(f.chains[4]["PREROUTING"]) != 0 {
			t.Fatal("回退后不得留下跳转")
		}
		// Once the lock is free again the same commit must succeed.
		delete(f.lockOn, "iptables -t mangle -N "+ChainPre)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("锁恢复后应可重新启用: %v", err)
		}
	})

	t.Run("remove-stops-at-known-step", func(t *testing.T) {
		f := newFake()
		m, lease := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// The lock is lost while the first OUTPUT jump is being removed.
		const hook = "iptables -t mangle -D OUTPUT -p udp -j " + ChainOut
		f.lockOn[hook] = true
		err := m.Remove(ctx())
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindUnknown || !ne.Retryable {
			t.Fatalf("撤销期间锁超时应为可重试的 unknown，实际 %v", err)
		}
		if !strings.Contains(ne.Cause, "xtables 锁") {
			t.Fatalf("原因应指明 xtables 锁: %s", ne.Cause)
		}
		l, _ := LoadLease(lease)
		if l == nil || l.State != LeasePartial {
			t.Fatalf("锁超时后应保留 partial 租约以便续做: %v", l)
		}
		if l.Owns("4OUTTCP") || !l.Owns("4OUTUDP") || !l.Owns("4RULE") {
			t.Fatalf("租约应记录已完成与未完成的步骤: %v", l.Owned)
		}
		// The remaining steps resume cleanly once the lock is free.
		delete(f.lockOn, hook)
		if err := m.Remove(ctx()); err != nil {
			t.Fatalf("锁恢复后撤销应完成: %v", err)
		}
		if l, _ := LoadLease(lease); l != nil {
			t.Fatalf("完成后应删除租约: %s", l.Describe())
		}
	})

	t.Run("status-unknown", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		f.lockOn["iptables -t mangle -S"] = true
		st, err := m.Status(ctx())
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if st.Up() || st.State != "partial" || st.V4.Problem != ProblemUnknown {
			t.Fatalf("锁超时时状态不得报正常: %s %+v", st.State, st.V4)
		}
		if !strings.Contains(strings.Join(st.V4.Detail, " "), lockMarker) {
			t.Fatalf("细节应说明锁等待超时: %v", st.V4.Detail)
		}
	})
}

// ---------------------------------------------------------------------------
// 2. uid scope: per-UID dispatch chain instead of one negated owner rule.
// ---------------------------------------------------------------------------

func TestUIDScopeUsesDispatchChain(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	uids := []int{10001, 10002, 10003}
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: uids}); err != nil {
		t.Fatalf("Apply(uid): %v", err)
	}
	l, _ := LoadLease(lease)
	if l.Model != LeaseModel {
		t.Fatalf("租约应记录规则模型 %d，实际 %d", LeaseModel, l.Model)
	}
	for _, ver := range []int{4, 6} {
		out := f.chains[ver][ChainOut]
		// No negated owner match anywhere: that was the old single-line model.
		if ruleIndex(out, "! --uid-owner") >= 0 {
			t.Fatalf("v%d NSB_OUT 仍含否定式 UID 规则: %v", ver, out)
		}
		for _, r := range out {
			if n := countTokens(r, "--uid-owner"); n > 1 {
				t.Fatalf("v%d 单条 NSB_OUT 规则含 %d 个 --uid-owner: %v", ver, n, r)
			}
		}
		// The dispatch chain: one positive jump per UID, then the final RETURN.
		uid := f.chains[ver][ChainUID]
		if len(uid) != len(uids)+1 {
			t.Fatalf("v%d NSB_UID 规则数应为 %d，实际 %d: %v", ver, len(uids)+1, len(uid), uid)
		}
		for i, u := range uids {
			want := "-m owner --uid-owner " + strconv.Itoa(u) + " -j " + ChainOut
			if got := strings.Join(uid[i], " "); got != want {
				t.Fatalf("v%d NSB_UID 第 %d 条应为 %q，实际 %q", ver, i+1, want, got)
			}
		}
		if strings.Join(uid[len(uid)-1], " ") != "-j RETURN" {
			t.Fatalf("v%d NSB_UID 末尾必须是无条件 RETURN: %v", ver, uid[len(uid)-1])
		}
		// OUTPUT enters the dispatch chain only.
		for _, r := range f.chains[ver]["OUTPUT"] {
			if jumpTarget(r) != ChainUID {
				t.Fatalf("v%d OUTPUT 只能跳 NSB_UID: %v", ver, r)
			}
		}
		if len(f.chains[ver]["PREROUTING"]) != 1 {
			t.Fatalf("v%d PREROUTING 跳转数量异常: %v", ver, f.chains[ver]["PREROUTING"])
		}
	}
	// Hooks are unchanged in count: two OUTPUT jumps plus one PREROUTING jump.
	if n := hookCount(f); n != 6 {
		t.Fatalf("入口数量应为 6，实际 %d", n)
	}
	if st, err := m.Status(ctx()); err != nil || !st.Up() {
		t.Fatalf("分应用接管后应为 up: %v %+v", err, st)
	}
	// The uid chain is journalled per family and removed in dependency order:
	// NSB_UID references NSB_OUT, so it must go first.
	if !l.Owns("4UID") || !l.Owns("6UID") {
		t.Fatalf("租约未记录 NSB_UID 所有权: %v", l.Owned)
	}
	f.calls = nil
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	uidDel, outDel := -1, -1
	for i, c := range f.calls {
		if strings.Contains(c, "-X "+ChainUID) {
			uidDel = i
		}
		if strings.Contains(c, "-X "+ChainOut) {
			outDel = i
		}
	}
	if uidDel < 0 || outDel < 0 || uidDel > outDel {
		t.Fatalf("NSB_UID 必须先于 NSB_OUT 删除: uid=%d out=%d: %v", uidDel, outDel, f.calls)
	}
	if _, ok := f.chains[4][ChainUID]; ok {
		t.Fatal("NSB_UID 残留")
	}
	if st, _ := m.Status(ctx()); st.State != "down" {
		t.Fatalf("撤销后状态应为 down，实际 %s", st.State)
	}
}

// Many selected apps must not produce one oversized rule: every UID gets its own
// short line, and the whole chain still verifies and tears down.
func TestUIDScopeManyAppsStaySmall(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	var uids []int
	for u := 10001; u <= 10060; u++ {
		uids = append(uids, u)
	}
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: uids}); err != nil {
		t.Fatalf("Apply(60 uids): %v", err)
	}
	if got := len(f.chains[4][ChainUID]); got != len(uids)+1 {
		t.Fatalf("NSB_UID 规则数应为 %d，实际 %d", len(uids)+1, got)
	}
	maxLen := 0
	for _, r := range f.chains[4][ChainUID] {
		line := strings.Join(r, " ")
		if len(line) > maxLen {
			maxLen = len(line)
		}
		if n := countTokens(r, "--uid-owner"); n > 1 {
			t.Fatalf("单条规则含 %d 个 UID: %s", n, line)
		}
	}
	if maxLen > 60 {
		t.Fatalf("单条规则过长（%d 字符），未做到逐条分发: %q", maxLen, maxLen)
	}
	// No command line grows with the number of apps either.
	for _, line := range f.rawCallsLocked() {
		if len(line) > 200 {
			t.Fatalf("出现随应用数增长的超长命令行（%d 字符）: %s", len(line), line)
		}
	}
	if st, err := m.Status(ctx()); err != nil || !st.Up() {
		t.Fatalf("60 个应用接管后应为 up: %v %+v", err, st)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if l, _ := LoadLease(lease); l != nil {
		t.Fatalf("撤销后应删除租约: %s", l.Describe())
	}
}

// DNS of unselected apps must never be captured: the shared resolver (netd,
// uid 0) reaches OUTPUT with no app identity, and in uid scope it never enters
// NSB_OUT at all, so there is no way for an unselected app to receive a FakeIP
// address it could not route.
func TestUIDScopeDoesNotCaptureSharedDNS(t *testing.T) {
	f := newFake()
	m, _ := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001}}); err != nil {
		t.Fatalf("Apply(uid): %v", err)
	}
	out := f.chains[4][ChainOut]
	// Nothing in a builtin chain matches DNS: OUTPUT only enters NSB_UID.
	if ruleIndex(f.chains[4]["OUTPUT"], "--dport 53") >= 0 {
		t.Fatalf("OUTPUT 不得前置 DNS 劫持: %v", f.chains[4]["OUTPUT"])
	}
	// The dispatch chain matches owners only, never ports or addresses.
	for _, r := range f.chains[4][ChainUID] {
		line := strings.Join(r, " ")
		for _, bad := range []string{"--dport", "-p ", "-d ", "! --uid-owner"} {
			if strings.Contains(line, bad) {
				t.Fatalf("NSB_UID 不得含 %q: %s", bad, line)
			}
		}
	}
	// DNS 53 takeover lives inside NSB_OUT, which only selected UIDs reach.
	if ruleIndex(out, "--dport 53") < 0 {
		t.Fatalf("NSB_OUT 应保留已选 UID 的 DNS 53 接管: %v", out)
	}
	// netd (uid 0) and system UIDs are never negated out of NSB_OUT.
	if ruleIndex(out, "! --uid-owner") >= 0 {
		t.Fatalf("NSB_OUT 不得出现否定式 owner 规则: %v", out)
	}
	// The limitation is reported, not hidden: Status must carry the note.
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Warnings) != 1 || st.Warnings[0] != WarnSharedDNSUID {
		t.Fatalf("分应用模式应给出共享 DNS 警告: %v", st.Warnings)
	}
	if !strings.Contains(WarnSharedDNSUID, "netd") {
		t.Fatalf("警告文本应说明 netd 共享 DNS: %s", WarnSharedDNSUID)
	}
	// Global scope has no such limitation and no warning.
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply(all): %v", err)
	}
	st, _ = m.Status(ctx())
	if len(st.Warnings) != 0 {
		t.Fatalf("全局模式不应出现该警告: %v", st.Warnings)
	}
	if _, ok := f.chains[4][ChainUID]; ok {
		t.Fatal("全局模式不得保留 NSB_UID 链")
	}
	for _, r := range f.chains[4]["OUTPUT"] {
		if jumpTarget(r) != ChainOut {
			t.Fatalf("全局模式 OUTPUT 应直接跳 NSB_OUT: %v", r)
		}
	}
}

// Damage inside the dispatch chain must be detected object by object, exactly
// like the other two chains.
func TestUIDChainDamageAndDrift(t *testing.T) {
	setup := func(t *testing.T) (*Manager, *fakeSystem) {
		t.Helper()
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001, 10002}}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if st, _ := m.Status(ctx()); !st.Up() {
			t.Fatalf("前置条件失败: %s %v", st.State, st.Detail)
		}
		return m, f
	}

	t.Run("missing-chain", func(t *testing.T) {
		m, f := setup(t)
		delete(f.chains[4], ChainUID)
		f.chains[4]["OUTPUT"] = nil
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.Chains || st.V4.Problem != ProblemMissing {
			t.Fatalf("NSB_UID 缺失必须判为 missing: %+v", st.V4)
		}
		if !strings.Contains(strings.Join(st.V4.Detail, " "), ChainUID) {
			t.Fatalf("细节应点名 NSB_UID: %v", st.V4.Detail)
		}
	})
	t.Run("extra-uid", func(t *testing.T) {
		m, f := setup(t)
		rules := f.chains[4][ChainUID]
		// Insert an extra app right before the final RETURN.
		extra := []string{"-m", "owner", "--uid-owner", "10999", "-j", ChainOut}
		f.chains[4][ChainUID] = append(append([][]string{}, rules[:len(rules)-1]...), extra, rules[len(rules)-1])
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.Scope || st.V4.Rules {
			t.Fatalf("擅自扩大分应用范围必须检出: %+v", st.V4)
		}
		if !strings.Contains(strings.Join(st.V4.Detail, " "), "接管范围与租约不符") {
			t.Fatalf("细节应说明接管范围: %v", st.V4.Detail)
		}
	})
	t.Run("return-removed", func(t *testing.T) {
		m, f := setup(t)
		rules := f.chains[4][ChainUID]
		f.chains[4][ChainUID] = rules[:len(rules)-1]
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.Scope || st.V4.Rules || st.V4.Problem != ProblemDamaged {
			t.Fatalf("缺少末尾 RETURN 必须判为 damaged: %+v", st.V4)
		}
	})
	t.Run("foreign-jump-keeps-chain", func(t *testing.T) {
		m, f := setup(t)
		// A foreign jump into NSB_UID must stop both the status verdict and the
		// cleanup: the chain is never flushed while someone else references it.
		f.chains[4]["OUTPUT"] = append(f.chains[4]["OUTPUT"], []string{"-d", "203.0.113.0/24", "-j", ChainUID})
		st, _ := m.Status(ctx())
		if st.Up() || st.V4.Hooks || st.V4.Problem != ProblemConflict {
			t.Fatalf("外部跳转必须判为 conflict: %+v", st.V4)
		}
		if err := m.Remove(ctx()); err == nil {
			t.Fatal("存在外部跳转时 Remove 不得成功")
		}
		for _, c := range f.writeCommands() {
			if strings.Contains(c, "-F "+ChainUID) || strings.Contains(c, "-X "+ChainUID) {
				t.Fatalf("被外部引用的链不得清空/删除: %s", c)
			}
		}
	})
}

// A failed commit in uid scope rolls the dispatch chain back as well.
func TestUIDScopeRollbackRemovesDispatchChain(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	f.writeFail = "-A " + ChainUID
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001}}); err == nil {
		t.Fatal("写入 NSB_UID 规则失败时必须报错")
	}
	if l, _ := LoadLease(lease); l != nil {
		t.Fatalf("回退后不应保留租约: %s", l.Describe())
	}
	for _, ver := range []int{4, 6} {
		if _, ok := f.chains[ver][ChainUID]; ok {
			t.Fatalf("v%d NSB_UID 未回退", ver)
		}
		if _, ok := f.chains[ver][ChainOut]; ok {
			t.Fatalf("v%d NSB_OUT 未回退", ver)
		}
		if len(f.chains[ver]["OUTPUT"]) != 0 || len(f.chains[ver]["PREROUTING"]) != 0 {
			t.Fatalf("v%d 跳转未回退", ver)
		}
	}
	f.writeFail = ""
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001}}); err != nil {
		t.Fatalf("回退后应可重新启用: %v", err)
	}
	if st, _ := m.Status(ctx()); !st.Up() {
		t.Fatalf("重新启用后应为 up: %s %v", st.State, st.Detail)
	}
}

// The incremental LAN path in uid scope must touch only the LAN block: the
// dispatch chain, the hooks and the RPDB resources stay untouched.
func TestUIDScopeIncrementalLAN(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001, 10002}}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	uidBefore := append([][]string{}, f.chains[4][ChainUID]...)
	hooksBefore := hookCount(f)

	f.addrOut[4] = "1: lo    inet 127.0.0.1/8 scope host lo\n" +
		"2: wlan0    inet 192.168.2.5/24 brd 192.168.2.255 scope global wlan0\n"
	f.calls = nil
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001, 10002}}); err != nil {
		t.Fatalf("局域网变化 Apply: %v", err)
	}
	writes := f.writeCommands()
	if len(writes) != 2 {
		t.Fatalf("uid 模式的局域网变化也只应写 2 条，实际 %d: %v", len(writes), writes)
	}
	for _, c := range writes {
		if strings.Contains(c, ChainUID) {
			t.Fatalf("局域网增量不得改动 NSB_UID: %s", c)
		}
		if !strings.Contains(c, "-I "+ChainOut+" ") && !strings.Contains(c, "-D "+ChainOut+" -d 192.168.1.0/24 -j RETURN") {
			t.Fatalf("出现意外写入: %s", c)
		}
	}
	if hookCount(f) != hooksBefore {
		t.Fatalf("入口数量被改动: %d -> %d", hooksBefore, hookCount(f))
	}
	if len(f.chains[4][ChainUID]) != len(uidBefore) {
		t.Fatalf("NSB_UID 内容被改动: %v", f.chains[4][ChainUID])
	}
	if st, err := m.Status(ctx()); err != nil || !st.Up() {
		t.Fatalf("增量更新后应为 up: %v %+v", err, st)
	}
	l, _ := LoadLease(lease)
	if l == nil || len(l.LAN4) != 1 || l.LAN4[0] != "192.168.2.0/24" {
		t.Fatalf("租约应记录新网段: %v", l)
	}
	if l.Scope.Kind != ScopeUID || len(l.Scope.UIDs) != 2 || l.Model != LeaseModel {
		t.Fatalf("增量更新不得改动范围与模型: %+v", l)
	}
}

// ---------------------------------------------------------------------------
// 3. rc3 legacy uid lease: refused, never silently rewritten or deleted.
// ---------------------------------------------------------------------------

func TestLegacyUIDLeaseIsRefused(t *testing.T) {
	f := newFake()
	lease, legacy := legacyUIDLease(t)
	// Give the fake a chain that looks like the old layout, so any attempt to
	// touch it would be visible.
	f.chains[4][ChainOut] = [][]string{
		{"-m", "owner", "!", "--uid-owner", "10001", "-m", "owner", "!", "--uid-owner", "10002", "-j", "RETURN"},
	}
	m := newManagerAt(t, f, lease, procRoot(t, true))

	// The lease is still readable so that it can be reported (it is not
	// unparsable: rc3 wrote it, and its checksum is intact).
	loaded, err := LoadLease(lease)
	if err != nil || loaded == nil {
		t.Fatalf("旧版租约应仍可解析以便报告: %v", err)
	}
	if !loaded.IsLegacyUID() {
		t.Fatal("缺少模型标记的分应用租约必须识别为旧版")
	}
	if loaded.Describe() != legacy.Describe() {
		t.Fatalf("描述不一致: %s != %s", loaded.Describe(), legacy.Describe())
	}

	// The preflight reports it as a conflict, not as a ready system.
	if p, perr := m.Probe(ctx()); perr != nil || p.State != "conflict" {
		t.Fatalf("旧版租约的预检应为 conflict: %v %+v", perr, p)
	}

	// Apply refuses before the first write and says what to do.
	err = m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001}})
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindUnsupported || ne.Retryable {
		t.Fatalf("旧版租约必须报不可重试的 unsupported，实际 %v", err)
	}
	joined := ne.Cause + " " + strings.Join(ne.Detail, " ") + " " + ne.Hint
	if !strings.Contains(ne.Cause, "旧版") || !strings.Contains(ne.Hint, "旧版本") || !strings.Contains(ne.Hint, "停止") {
		t.Fatalf("必须明确要求先用旧版本停止接管: %s | %s", ne.Cause, ne.Hint)
	}
	if !strings.Contains(joined, "model=0") {
		t.Fatalf("错误应带上租约摘要: %s", joined)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("旧版租约不得被改动: %v", w)
	}
	if len(f.chains[4][ChainOut]) != 1 {
		t.Fatal("旧版规则被改动")
	}
	// A global-scope request must not be used to sneak past the old uid layout.
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
		t.Fatal("旧版分应用租约存在时不得直接改为全局接管")
	}

	// Remove refuses too: the old rules are not this model's rules.
	err = m.Remove(ctx())
	ne, ok = err.(*Error)
	if !ok || ne.Kind != KindUnsupported || ne.Retryable {
		t.Fatalf("旧版租约的 Remove 也必须拒绝，实际 %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("旧版租约的规则不得被删除: %v", w)
	}
	if l, _ := LoadLease(lease); l == nil {
		t.Fatal("拒绝清理时必须保留租约")
	}
	if len(f.chains[4][ChainOut]) != 1 {
		t.Fatal("旧版规则被删除")
	}

	// Status reports the situation instead of guessing at damage.
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.State != "partial" || st.Problem != ProblemLegacy {
		t.Fatalf("旧版租约应报 partial/legacy，实际 %s/%s", st.State, st.Problem)
	}
	detail := strings.Join(st.Detail, " ")
	if !strings.Contains(detail, "旧版分应用租约") || !strings.Contains(detail, "旧版本") {
		t.Fatalf("状态细节应说明旧版与处理方式: %s", detail)
	}
	if len(st.Warnings) != 1 || st.Warnings[0] != WarnSharedDNSUID {
		t.Fatalf("分应用租约应带上共享 DNS 警告: %v", st.Warnings)
	}
}

// The event path sees the same refusal: a legacy lease is inspected, reported
// and never committed over.
func TestLegacyUIDLeaseRefusedOnEventPath(t *testing.T) {
	f := newFake()
	lease, _ := legacyUIDLease(t)
	f.chains[4][ChainOut] = [][]string{
		{"-m", "owner", "!", "--uid-owner", "10001", "-j", "RETURN"},
	}
	m := newManagerAt(t, f, lease, procRoot(t, true))
	ins, err := m.Inspect(ctx())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if ins.Probe == nil || ins.Probe.State != "conflict" {
		t.Fatalf("旧版租约的预检应报冲突而不是可接管: %+v", ins.Probe)
	}
	if !strings.Contains(strings.Join(ins.Probe.Conflicts, " "), "旧版分应用租约") {
		t.Fatalf("冲突原因应说明旧版租约: %v", ins.Probe.Conflicts)
	}
	if ins.Status == nil || ins.Status.Problem != ProblemLegacy {
		t.Fatalf("观测到的状态应为 legacy: %+v", ins.Status)
	}
	err = m.ApplyInspected(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001}}, ins)
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindUnsupported || ne.Retryable {
		t.Fatalf("事件路径同样必须拒绝旧版租约，实际 %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("不得写入任何规则: %v", w)
	}
	if len(f.chains[4][ChainOut]) != 1 {
		t.Fatal("旧版规则被改动")
	}
}

// A lease written by this version is never mistakable for the legacy layout.
func TestNewLeaseIsNotLegacy(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001}}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, err := LoadLease(lease)
	if err != nil || l == nil {
		t.Fatalf("LoadLease: %v", err)
	}
	if l.IsLegacyUID() {
		t.Fatal("本版本写入的租约不得被判为旧版")
	}
	// A hand-written lease claiming an unknown future model is rejected: this
	// code cannot own a layout it does not know.
	l.Model = LeaseModel + 1
	if err := l.Save(lease); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLease(lease); err == nil {
		t.Fatal("未知规则模型必须被拒绝")
	}
	if err := m.Remove(ctx()); err == nil {
		t.Fatal("未知规则模型的租约不得被清理")
	} else if ne, ok := err.(*Error); !ok || ne.Kind != KindUnknown {
		t.Fatalf("未知模型应报 unknown，实际 %v", err)
	}
}

// ---------------------------------------------------------------------------
// 4. IPv6 capability through stack.IPv6.
// ---------------------------------------------------------------------------

// A device without IPv6 must not be asked for ip6tables at all, and the lease
// it produces covers IPv4 only.
func TestIPv6DisabledDeviceNeverQueriesV6Tool(t *testing.T) {
	f := newFake()
	f.missing["ip6tables"] = true
	root := procRootV6Off(t)
	lease := filepath.Join(t.TempDir(), "lease.json")
	m := newManagerAt(t, f, lease, root)

	p, err := m.Probe(ctx())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if p.V6 || !p.V4 {
		t.Fatalf("无 IPv6 设备应判定 V6=false: %+v", p)
	}
	if p.State != "ready" {
		t.Fatalf("缺少 ip6tables 不应成为无 IPv6 设备的冲突: %+v", p)
	}
	if len(p.LAN6) != 0 {
		t.Fatalf("无 IPv6 时不应发现 IPv6 网段: %v", p.LAN6)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "ip6tables") || strings.HasPrefix(c, "ip -6") {
			t.Fatalf("无 IPv6 设备不得调用 IPv6 工具: %v", f.calls)
		}
	}

	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, _ := LoadLease(lease)
	if l == nil || !l.V4 || l.V6 {
		t.Fatalf("租约应只覆盖 IPv4: %+v", l)
	}
	for _, k := range l.Owned {
		if strings.HasPrefix(k, "6") {
			t.Fatalf("租约不得记录 IPv6 所有权: %v", l.Owned)
		}
	}
	if len(f.chains[6][ChainOut]) != 0 || len(f.chains[6][ChainPre]) != 0 {
		t.Fatal("不得写入任何 IPv6 规则")
	}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.Up() || !st.V4.OK() {
		t.Fatalf("无 IPv6 设备上的 IPv4 接管应为 up: %s %v", st.State, st.Detail)
	}
	if len(st.V6.Detail) == 0 || !strings.Contains(strings.Join(st.V6.Detail, " "), "IPv6 未启用") {
		t.Fatalf("状态应说明 IPv6 未启用: %v", st.V6.Detail)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "ip6tables") || strings.HasPrefix(c, "ip -6") {
			t.Fatalf("全程不得调用 IPv6 工具: %v", f.calls)
		}
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if l, _ := LoadLease(lease); l != nil {
		t.Fatalf("撤销后应删除租约: %s", l.Describe())
	}
	for _, c := range f.calls {
		if strings.Contains(c, "ip6tables") || strings.HasPrefix(c, "ip -6") {
			t.Fatalf("撤销路径也不得调用 IPv6 工具: %v", f.calls)
		}
	}
}

// An undecidable IPv6 capability is an error, never "enabled" and never
// "disabled": no write and no claim of absence.
func TestIPv6ProbeFailureBlocksEverything(t *testing.T) {
	f := newFake()
	root := procRootV6Unknown(t)
	lease := filepath.Join(t.TempDir(), "lease.json")
	m := newManagerAt(t, f, lease, root)

	p, err := m.Probe(ctx())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if p.State != "unknown" || len(p.Unknown) == 0 {
		t.Fatalf("无法判定 IPv6 必须判为 unknown: %+v", p)
	}
	if !strings.Contains(strings.Join(p.Unknown, " "), "IPv6 能力") {
		t.Fatalf("预检原因应指明 IPv6 能力探测: %v", p.Unknown)
	}
	err = m.Apply(ctx(), Scope{Kind: ScopeAll})
	if ne, ok := err.(*Error); !ok || ne.Kind != KindUnknown || !ne.Retryable {
		t.Fatalf("IPv6 能力未知时必须报可重试的 unknown，实际 %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("能力未知时不得写入: %v", w)
	}
	if l, _ := LoadLease(lease); l != nil {
		t.Fatalf("能力未知时不得留下租约: %s", l.Describe())
	}
	// Without a lease, Remove cannot prove absence either.
	err = m.Remove(ctx())
	if ne, ok := err.(*Error); !ok || ne.Kind != KindUnknown || !ne.Retryable {
		t.Fatalf("无租约且 IPv6 能力未知时 Remove 必须报 unknown，实际 %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("不得写入: %v", w)
	}
	// Status without a lease cannot claim "down" either.
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.State != "unknown" || st.Problem != ProblemUnknown {
		t.Fatalf("无租约且 IPv6 能力未知时状态应为 unknown，实际 %s/%s", st.State, st.Problem)
	}
	if !strings.Contains(strings.Join(st.Detail, " "), "IPv6 能力") {
		t.Fatalf("状态细节应说明 IPv6 能力: %v", st.Detail)
	}
}

// A dual-stack lease written earlier must still be cleaned up when the device
// currently reports no IPv6 at all: the lease is the ownership proof, not the
// current capability.
func TestLegacyDualStackLeaseStillCleanedOnV6DisabledDevice(t *testing.T) {
	f := newFake()
	lease := filepath.Join(t.TempDir(), "lease.json")
	// Committed while the device still had IPv6.
	m1 := newManagerAt(t, f, lease, procRoot(t, true))
	if err := m1.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, _ := LoadLease(lease)
	if l == nil || !l.V6 {
		t.Fatalf("前置条件失败：应为双栈租约: %+v", l)
	}

	// The same device now reports no IPv6 at all (ip6tables still installed, so
	// the IPv6 objects can actually be removed).
	m2 := newManagerAt(t, f, lease, procRootV6Off(t))
	f.calls = nil
	if err := m2.Remove(ctx()); err != nil {
		t.Fatalf("旧双栈租约必须仍可清理: %v", err)
	}
	for _, ver := range []int{4, 6} {
		if _, ok := f.chains[ver][ChainOut]; ok {
			t.Fatalf("v%d NSB_OUT 残留", ver)
		}
		if _, ok := f.chains[ver][ChainPre]; ok {
			t.Fatalf("v%d NSB_PRE 残留", ver)
		}
		if len(f.chains[ver]["OUTPUT"]) != 0 || len(f.chains[ver]["PREROUTING"]) != 0 {
			t.Fatalf("v%d 跳转残留", ver)
		}
		for _, r := range f.ipRules[ver] {
			if r.Table == l.Table {
				t.Fatalf("v%d RPDB 残留: %+v", ver, r)
			}
		}
		if len(f.routes[ver][l.Table]) != 0 {
			t.Fatalf("v%d 路由表残留: %v", ver, f.routes[ver][l.Table])
		}
	}
	if l, _ := LoadLease(lease); l != nil {
		t.Fatalf("撤销后应删除租约: %s", l.Describe())
	}
	if st, _ := m2.Status(ctx()); st.State != "down" {
		t.Fatalf("撤销后状态应为 down，实际 %s", st.State)
	}
}

// A dual-stack lease whose IPv6 objects cannot be removed (tool missing) must
// not be half-rebuilt: the increment is refused before the first write.
func TestDualStackLeaseRefusedWhenV6ToolMissing(t *testing.T) {
	f := newFake()
	lease := filepath.Join(t.TempDir(), "lease.json")
	m1 := newManagerAt(t, f, lease, procRoot(t, true))
	if err := m1.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	f.calls = nil
	f.missing["ip6tables"] = true
	m2 := newManagerAt(t, f, lease, procRootV6Off(t))

	err := m2.Apply(ctx(), Scope{Kind: ScopeAll})
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindUnknown || !ne.Retryable {
		t.Fatalf("旧租约的 IPv6 工具缺失时必须报可重试的 unknown，实际 %v", err)
	}
	if !strings.Contains(ne.Cause, "ip6tables") {
		t.Fatalf("原因应指明缺少的工具: %s", ne.Cause)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("不得在无法撤销旧租约时写入: %v", w)
	}
	if len(f.chains[6][ChainOut]) == 0 {
		t.Fatal("旧租约的 IPv6 规则不得被部分删除")
	}
	// Remove refuses the same way and keeps the lease as evidence.
	err = m2.Remove(ctx())
	if ne, ok := err.(*Error); !ok || ne.Kind != KindUnknown {
		t.Fatalf("工具缺失时 Remove 必须报 unknown，实际 %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("不得写入: %v", w)
	}
	if l, _ := LoadLease(lease); l == nil {
		t.Fatal("无法撤销时必须保留租约")
	}
	// With the tool restored, the cleanup completes (the missing-tool answer is
	// cached per manager, so a fresh one is used).
	delete(f.missing, "ip6tables")
	if err := freshManager(m2, f).Remove(ctx()); err != nil {
		t.Fatalf("工具恢复后应可清理: %v", err)
	}
	if l, _ := LoadLease(lease); l != nil {
		t.Fatalf("清理后应删除租约: %s", l.Describe())
	}
}

// Status without a lease on a v6-less device must not query ip6tables either.
func TestStatusWithoutLeaseSkipsMissingV6Tool(t *testing.T) {
	f := newFake()
	f.missing["ip6tables"] = true
	m := newManagerAt(t, f, filepath.Join(t.TempDir(), "lease.json"), procRootV6Off(t))
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.State != "down" {
		t.Fatalf("无租约无残留时应为 down，实际 %s: %v", st.State, st.Detail)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "ip6tables") || strings.HasPrefix(c, "ip -6") {
			t.Fatalf("无 IPv6 设备不得调用 IPv6 工具: %v", f.calls)
		}
	}
}

// countTokens counts occurrences of one token in a rule.
func countTokens(rule []string, tok string) int {
	n := 0
	for _, t := range rule {
		if t == tok {
			n++
		}
	}
	return n
}
