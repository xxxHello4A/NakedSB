package netrules

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"nakedsb.local/manager/internal/events"
)

func ctx() context.Context { return context.Background() }

func ruleIndex(rules [][]string, substr string) int {
	for i, r := range rules {
		if strings.Contains(strings.Join(r, " "), substr) {
			return i
		}
	}
	return -1
}

func removeFile(root, rel string) error {
	return os.Remove(filepath.Join(root, rel))
}

func writeFile(root, rel, content string) error {
	return os.WriteFile(filepath.Join(root, rel), []byte(content), 0o644)
}

// Scenario: happy path. The generated model must keep the verified v0.1
// semantics: dual family, TPROXY 7893 on loopback, core uid+gid joint
// exclusion, DNS 53 before the LAN exceptions, FakeIP never excluded.
func TestApplyBuildsVerifiedDataPlane(t *testing.T) {
	f := newFake()
	// A misconfigured interface carrying a FakeIP range must still not create a
	// LAN exception for 198.19.0.0/16.
	f.addrOut[4] = "1: lo    inet 127.0.0.1/8 scope host lo\n" +
		"2: wlan0    inet 192.168.1.5/24 brd 192.168.1.255 scope global wlan0\n" +
		"3: rmnet0    inet 198.19.0.5/16 scope global rmnet0\n"
	m, lease := newTestManager(t, f, true)

	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, err := LoadLease(lease)
	if err != nil || l == nil {
		t.Fatalf("lease 缺失: %v", err)
	}
	if l.State != LeaseActive || l.Mark != "0x10000000" || l.Table != 7100 || l.Pref != PrefMin {
		t.Fatalf("租约参数不符: %s", l.Describe())
	}

	for _, ver := range []int{4, 6} {
		out := f.chains[ver][ChainOut]
		pre := f.chains[ver][ChainPre]
		if len(out) == 0 || len(pre) == 0 {
			t.Fatalf("v%d 规则为空", ver)
		}
		if ruleIndex(out, "--uid-owner 0 --gid-owner 17999") < 0 {
			t.Errorf("v%d 缺少核心 uid+gid 联合排除", ver)
		}
		if ruleIndex(out, "--uid-owner 1001") < 0 {
			t.Errorf("v%d 缺少 DNS 前的 radio 例外", ver)
		}
		dns := ruleIndex(out, "--dport 53 -m conntrack")
		lanNet := "192.168.1.0/24"
		if ver == 6 {
			lanNet = "fd00:1::/64"
		}
		lan := ruleIndex(out, "-d "+lanNet)
		if dns < 0 || lan < 0 || dns > lan {
			t.Errorf("v%d DNS 53 必须在 LAN 例外之前: dns=%d lan=%d", ver, dns, lan)
		}
		if ruleIndex(out, "198.19.0.0/16") >= 0 {
			t.Errorf("v%d FakeIP 被 LAN 例外排除", ver)
		}
		if ruleIndex(out, "--uid-owner 1000") < dns {
			t.Errorf("v%d 系统 UID 例外必须在 DNS 之后", ver)
		}
		if pre[0][len(pre[0])-1] != markSpec("0x10000000") {
			t.Errorf("v%d TPROXY mark 不符: %v", ver, pre[0])
		}
		if ruleIndex(pre, "--on-port 7893") < 0 {
			t.Errorf("v%d 透明端口不是 7893", ver)
		}
		if ruleIndex(pre, "--on-ip 127.0.0.1") >= 0 && ver == 6 {
			t.Errorf("v6 使用了 IPv4 的 on-ip")
		}
	}
	if ruleIndex(f.chains[4]["OUTPUT"], "-j "+ChainOut) < 0 {
		t.Errorf("OUTPUT 未挂接 %s", ChainOut)
	}
	if ruleIndex(f.chains[4]["PREROUTING"], "-j "+ChainPre) < 0 {
		t.Errorf("PREROUTING 未挂接 %s", ChainPre)
	}
	first := f.writeCommands()[0]
	if !strings.HasPrefix(first, "iptables -t mangle -N "+ChainOut) {
		t.Errorf("第一条写命令意外: %s", first)
	}
	for _, c := range f.writeCommands() {
		if strings.Contains(c, " -F OUTPUT") || strings.Contains(c, " -F PREROUTING") {
			t.Errorf("出现系统链清理: %s", c)
		}
	}

	st, err := m.Status(ctx())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.Up() {
		t.Fatalf("接管后状态应为 up，实际 %s: %v", st.State, st.Detail)
	}
}

// Scenario 1: any unreadable answer must abort before the first write.
func TestPreflightUnknownBlocksEveryWrite(t *testing.T) {
	cases := []struct {
		name string
		key  string
	}{
		{"rpdb4", "ip -4 rule show"},
		{"mangle4", "iptables -t mangle -S"},
		{"mangle6", "ip6tables -t mangle -S"},
		{"route4-7100", "ip -4 route show table 7100"},
		{"route6-7100", "ip -6 route show table 7100"},
		{"addr4", "ip -4 -o addr show"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.failOn[tc.key] = 1
			m, lease := newTestManager(t, f, true)
			err := m.Apply(ctx(), Scope{Kind: ScopeAll})
			if err == nil {
				t.Fatalf("查询失败时必须拒绝启用")
			}
			ne, ok := err.(*Error)
			if !ok || ne.Kind != KindUnknown {
				t.Fatalf("错误类型应为 unknown，实际 %v", err)
			}
			if w := f.writeCommands(); len(w) != 0 {
				t.Fatalf("未知状态必须零写入，实际 %v", w)
			}
			if l, _ := LoadLease(lease); l != nil {
				t.Fatalf("未知状态不应留下租约")
			}
		})
	}
}

// Scenario 1b: an unreadable sysctl is unknown, never "default 0".
func TestUnreadableSysctlIsUnknown(t *testing.T) {
	f := newFake()
	lease := filepath.Join(t.TempDir(), "lease.json")
	root := procRoot(t, true)
	if err := removeFile(root, "sys/net/ipv4/conf/all/rp_filter"); err != nil {
		t.Fatal(err)
	}
	m := New(Options{Exec: f, LeasePath: lease, ProcRoot: root})
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
		t.Fatal("rp_filter 不可读时必须拒绝")
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("零写入要求被破坏: %v", w)
	}
}

// Scenario 2: chains with our name but no lease are never touched.
func TestOrphanChainsWithoutLease(t *testing.T) {
	f := newFake()
	f.chains[4][ChainOut] = [][]string{{"-d", "10.0.0.0/8", "-j", "RETURN"}}
	m, _ := newTestManager(t, f, true)

	err := m.Apply(ctx(), Scope{Kind: ScopeAll})
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindOrphan {
		t.Fatalf("应识别为 orphan，实际 %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("orphan 情况下不得写入: %v", w)
	}
	// Without a lease the rules stay, and "stop" must not report success: the
	// read-only residue check turns the leftover chain into an orphan error.
	if err := m.Remove(ctx()); err == nil {
		t.Fatal("无租约且存在自有链时 Remove 不得返回成功")
	} else if ne, ok := err.(*Error); !ok || ne.Kind != KindOrphan || ne.Retryable {
		t.Fatalf("无租约残留必须报不可重试的 orphan，实际 %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("无租约不得删除同名链: %v", w)
	}
	if len(f.chains[4][ChainOut]) != 1 {
		t.Fatal("同名链内容被改动")
	}
	st, _ := m.Status(ctx())
	if st.State != "orphan" || st.Problem != ProblemConflict {
		t.Fatalf("状态应为 orphan/conflict，实际 %s/%s", st.State, st.Problem)
	}
}

// Scenario 3: an existing lease for an older scope is fully replaced.
func TestOldLeaseSupersededByNewScope(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("首次 Apply: %v", err)
	}
	old, _ := LoadLease(lease)
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001, 10002}}); err != nil {
		t.Fatalf("换代 Apply: %v", err)
	}
	l, _ := LoadLease(lease)
	if l.Scope.Kind != ScopeUID || len(l.Scope.UIDs) != 2 {
		t.Fatalf("新租约范围不符: %s", l.Scope)
	}
	out := f.chains[4][ChainOut]
	// The uid scope is dispatched by its own chain: one positive --uid-owner
	// jump per managed UID followed by a final RETURN. NSB_OUT never carries a
	// negated owner match again, so no rule grows with the number of apps.
	if ruleIndex(out, "! --uid-owner") >= 0 {
		t.Errorf("NSB_OUT 不得再出现否定式 UID 规则: %v", out)
	}
	uidRules := f.chains[4][ChainUID]
	if len(uidRules) != 3 {
		t.Fatalf("NSB_UID 应为 2 条 UID 跳转 + 1 条末尾 RETURN，实际 %d 条: %v", len(uidRules), uidRules)
	}
	for i, uid := range []string{"10001", "10002"} {
		line := strings.Join(uidRules[i], " ")
		if !strings.Contains(line, "--uid-owner "+uid+" -j "+ChainOut) {
			t.Errorf("NSB_UID 第 %d 条应为 %s 的正向跳转: %s", i+1, uid, line)
		}
	}
	if strings.Join(uidRules[2], " ") != "-j RETURN" {
		t.Errorf("NSB_UID 末尾必须是无条件 RETURN: %v", uidRules[2])
	}
	// OUTPUT must enter the dispatch chain in uid scope, never NSB_OUT directly.
	for _, r := range f.chains[4]["OUTPUT"] {
		if jumpTarget(r) != ChainUID {
			t.Errorf("分应用模式下 OUTPUT 只能跳 NSB_UID: %v", r)
		}
	}
	if !l.Owns("4UID") || !l.Owns("6UID") {
		t.Errorf("两条 NSB_UID 链都必须记账: %v", l.Owned)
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
		t.Errorf("旧租约必须在重建前撤销: firstNew=%d lastDelete=%d", firstNew, lastDelete)
	}
	if l.Table != old.Table || l.Pref != old.Pref {
		t.Errorf("资源应可复用: old=%d/%d new=%d/%d", old.Table, old.Pref, l.Table, l.Pref)
	}
	st, _ := m.Status(ctx())
	if !st.Up() || st.Scope != "uid:10001,10002" {
		t.Fatalf("状态不符: %s scope=%s detail=%v", st.State, st.Scope, st.Detail)
	}
}

// Scenario 4: after a partial cleanup an externally rebuilt chain must not be
// flushed, and the lease must be preserved.
func TestPartialCleanupThenExternalRebuild(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	f.failOn["ip -4 rule del fwmark 0x10000000/0x10000000 lookup 7100 pref 6800"] = 2
	if err := m.Remove(ctx()); err == nil {
		t.Fatal("删除 RPDB 失败时 Remove 必须报错")
	}
	l, err := LoadLease(lease)
	if err != nil || l == nil {
		t.Fatalf("失败后必须保留租约: %v", err)
	}
	if l.State != LeasePartial {
		t.Errorf("租约状态应为 partial，实际 %s", l.State)
	}
	if l.Owns("4OUTTCP") || l.Owns("4OUTUDP") || !l.Owns("4RULE") {
		t.Errorf("租约应记录已撤销的跳转、保留未撤销的规则: %v", l.Owned)
	}
	if ruleIndex(f.chains[4]["OUTPUT"], "-j "+ChainOut) >= 0 {
		t.Error("OUTPUT 跳转应已摘除")
	}
	// An external actor now injects a foreign rule into our chain.
	f.chains[4][ChainOut] = append(f.chains[4][ChainOut], []string{"-d", "203.0.113.0/24", "-j", "ACCEPT"})
	delete(f.failOn, "ip -4 rule del fwmark 0x10000000/0x10000000 lookup 7100 pref 6800")
	err = m.Remove(ctx())
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindVerify {
		t.Fatalf("外部重建的同名链必须拒绝清空，实际 %v", err)
	}
	for _, c := range f.writeCommands() {
		if strings.Contains(c, "-F "+ChainOut) {
			t.Fatalf("不得清空含外部规则的自有链: %s", c)
		}
	}
	l2, _ := LoadLease(lease)
	if l2 == nil || !l2.Owns("4OUT") {
		t.Fatalf("失败必须保留租约与所有权: %v", l2)
	}
	// Removing the foreign rule restores a precise recovery.
	f.chains[4][ChainOut] = f.chains[4][ChainOut][:len(f.chains[4][ChainOut])-1]
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("清理外部改动后应可撤销: %v", err)
	}
	if l3, _ := LoadLease(lease); l3 != nil {
		t.Fatalf("完全撤销后应删除租约: %s", l3.Describe())
	}
	st, _ := m.Status(ctx())
	if st.State != "down" {
		t.Fatalf("撤销后状态应为 down，实际 %s", st.State)
	}
}

// Scenario 5: mark/table/pref/port collisions are three-state conflicts and
// never reach a write.
func TestResourceConflictsFailBeforeWrites(t *testing.T) {
	t.Run("mark-fallback", func(t *testing.T) {
		f := newFake()
		f.ipRules[4] = append(f.ipRules[4], fakeRule{Pref: 9000, Mark: 0x10000000, Table: 999})
		m, lease := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		l, _ := LoadLease(lease)
		if l.Mark != "0x20000000" {
			t.Fatalf("应回退到下一个候选位，实际 %s", l.Mark)
		}
	})
	t.Run("mark-exhausted", func(t *testing.T) {
		f := newFake()
		for i, mark := range []uint32{0x10000000, 0x20000000, 0x40000000} {
			f.ipRules[4] = append(f.ipRules[4], fakeRule{Pref: 9000 + i, Mark: mark, Table: 999})
		}
		m, _ := newTestManager(t, f, true)
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindConflict {
			t.Fatalf("应为 conflict，实际 %v", err)
		}
		if len(f.writeCommands()) != 0 {
			t.Fatalf("冲突时不得写入: %v", f.writeCommands())
		}
	})
	t.Run("table-exhausted", func(t *testing.T) {
		f := newFake()
		for _, tbl := range TableCandidates {
			f.routes[4][tbl] = []string{"10.0.0.0/8 dev rmnet0"}
		}
		m, _ := newTestManager(t, f, true)
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindConflict || !strings.Contains(strings.Join(ne.Detail, " "), "路由表") {
			t.Fatalf("应为路由表冲突，实际 %v", err)
		}
		if len(f.writeCommands()) != 0 {
			t.Fatalf("冲突时不得写入")
		}
	})
	t.Run("pref-exhausted", func(t *testing.T) {
		f := newFake()
		for p := PrefMin; p <= PrefMax; p++ {
			f.ipRules[6] = append(f.ipRules[6], fakeRule{Pref: p, Other: "from all lookup 1001"})
		}
		m, _ := newTestManager(t, f, true)
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindConflict || !strings.Contains(strings.Join(ne.Detail, " "), "优先级") {
			t.Fatalf("应为优先级冲突，实际 %v", err)
		}
		if len(f.writeCommands()) != 0 {
			t.Fatalf("冲突时不得写入")
		}
	})
	t.Run("port-taken", func(t *testing.T) {
		f := newFake()
		f.chains[4]["OTHER"] = [][]string{{"-p", "tcp", "-j", "TPROXY", "--on-port", "7893"}}
		m, _ := newTestManager(t, f, true)
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindConflict || !strings.Contains(strings.Join(ne.Detail, " "), "7893") {
			t.Fatalf("应为端口冲突，实际 %v", err)
		}
		if len(f.writeCommands()) != 0 {
			t.Fatalf("冲突时不得写入")
		}
	})
	t.Run("rp_filter", func(t *testing.T) {
		f := newFake()
		root := procRoot(t, true)
		if err := writeFile(root, "sys/net/ipv4/conf/all/rp_filter", "1\n"); err != nil {
			t.Fatal(err)
		}
		m := New(Options{Exec: f, LeasePath: filepath.Join(t.TempDir(), "l.json"), ProcRoot: root})
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindConflict || !strings.Contains(strings.Join(ne.Detail, " "), "rp_filter") {
			t.Fatalf("应为 rp_filter 冲突，实际 %v", err)
		}
	})
	t.Run("no-listener", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, false)
		err := m.Apply(ctx(), Scope{Kind: ScopeAll})
		ne, ok := err.(*Error)
		if !ok || ne.Kind != KindNoListener || !ne.Retryable {
			t.Fatalf("缺少监听应为可重试的 listener 错误，实际 %v", err)
		}
		if len(f.writeCommands()) != 0 {
			t.Fatalf("缺少监听时不得写入")
		}
	})
}

// Scenario 6: teardown order is OUTPUT → PREROUTING → RPDB → route → chains.
func TestRemoveOrderAndPrecision(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	f.calls = nil
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	order := []string{"-D OUTPUT", "-D PREROUTING", "rule del", "route del", "-F " + ChainOut, "-X " + ChainOut}
	last := -1
	for _, want := range order {
		idx := -1
		for i, c := range f.calls {
			if strings.Contains(c, want) {
				idx = i
				break
			}
		}
		if idx < 0 {
			t.Fatalf("缺少撤销步骤 %q: %v", want, f.calls)
		}
		if idx < last {
			t.Fatalf("撤销顺序错误: %q 出现在 %d，前一阶段在 %d", want, idx, last)
		}
		last = idx
	}
	if l, _ := LoadLease(lease); l != nil {
		t.Fatalf("租约应已删除: %s", l.Describe())
	}
	if len(f.chains[4][ChainOut]) != 0 || len(f.chains[4][ChainPre]) != 0 {
		t.Fatal("自有链应已删除")
	}
	for _, r := range f.ipRules[4] {
		if r.Table == 7100 {
			t.Fatalf("RPDB 规则残留: %+v", r)
		}
	}
	st, _ := m.Status(ctx())
	if st.State != "down" {
		t.Fatalf("状态应为 down，实际 %s", st.State)
	}
}

// A foreign jump into our chain is never deleted.
func TestForeignJumpStopsCleanup(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	f.chains[4]["OUTPUT"] = append(f.chains[4]["OUTPUT"], []string{"-d", "203.0.113.0/24", "-j", ChainOut})
	err := m.Remove(ctx())
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindVerify {
		t.Fatalf("未知跳转必须中止清理，实际 %v", err)
	}
	l, _ := LoadLease(lease)
	if l == nil || !l.Owns("4RULE") {
		t.Fatal("失败后必须保留租约以便恢复")
	}
	if len(f.chains[4][ChainOut]) == 0 {
		t.Fatal("链在失败情况下被清空")
	}
}

// Health reporting: damage must be visible per family and per object.
func TestStatusDetectsDamage(t *testing.T) {
	t.Run("empty-chain", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		f.chains[4][ChainOut] = nil
		st, err := m.Status(ctx())
		if err != nil {
			t.Fatal(err)
		}
		if st.State != "partial" || st.V4.OK() || st.V4.Problem != ProblemDamaged {
			t.Fatalf("空链必须判为 damaged: %s %+v", st.State, st.V4)
		}
		if !st.V6.OK() {
			t.Errorf("IPv6 未受损却被判为异常: %+v", st.V6)
		}
	})
	t.Run("reordered", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatal(err)
		}
		r := f.chains[4][ChainOut]
		r[0], r[1] = r[1], r[0]
		st, _ := m.Status(ctx())
		if st.State != "partial" || st.V4.Rules || st.V4.Problem != ProblemDamaged {
			t.Fatalf("改序必须判为 damaged: %+v", st.V4)
		}
	})
	t.Run("hook-missing", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatal(err)
		}
		f.chains[4]["OUTPUT"] = nil
		st, _ := m.Status(ctx())
		if st.State != "partial" || st.V4.Hooks {
			t.Fatalf("缺跳转必须检出: %+v", st.V4)
		}
	})
	t.Run("listener-missing", func(t *testing.T) {
		f := newFake()
		m, _ := newTestManager(t, f, true)
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatal(err)
		}
		if err := removeFile(m.procRoot, "net/udp"); err != nil {
			t.Fatal(err)
		}
		st, _ := m.Status(ctx())
		if st.V4.OK() {
			t.Fatal("监听缺失必须体现在状态")
		}
	})
}

// Probe is strictly read-only and reports resource choice plus LAN discovery.
func TestProbeIsReadOnly(t *testing.T) {
	f := newFake()
	m, _ := newTestManager(t, f, true)
	p, err := m.Probe(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !p.Ready() || p.Mark != "0x10000000" || p.Table != 7100 || p.Pref != PrefMin {
		t.Fatalf("预检结果不符: %+v", p)
	}
	if len(f.writeCommands()) != 0 {
		t.Fatalf("Probe 不得写入: %v", f.writeCommands())
	}
	if len(p.LAN4) != 1 || p.LAN4[0] != "192.168.1.0/24" {
		t.Fatalf("LAN 发现不符: %v", p.LAN4)
	}
	if len(p.LAN6) != 1 || p.LAN6[0] != "fd00:1::/64" {
		t.Fatalf("LAN6 发现不符: %v", p.LAN6)
	}
	if !p.Listeners {
		t.Fatal("监听应判定就绪")
	}
}

// A mid-commit failure must roll back the increment and leave no lease.
func TestCommitFailureRollsBackIncrement(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	f.writeFail = "-I PREROUTING"
	err := m.Apply(ctx(), Scope{Kind: ScopeAll})
	if err == nil {
		t.Fatal("提交失败必须报错")
	}
	l, _ := LoadLease(lease)
	if l != nil {
		t.Fatalf("回退成功后不应保留租约: %s", l.Describe())
	}
	if len(f.chains[4][ChainOut]) != 0 || len(f.chains[4][ChainPre]) != 0 {
		t.Fatal("回退后自有链应已删除")
	}
	if _, ok := f.chains[4][ChainOut]; ok {
		t.Fatal("NSB_OUT 链残留")
	}
	f.writeFail = ""
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("回退后应可重新启用: %v", err)
	}
}

// Scope normalization: never widen, drop invalid UIDs, collapse empty to off.
func TestScopeNormalization(t *testing.T) {
	if s := NormalizeScope(Scope{Kind: ScopeUID}); s.Kind != ScopeOff {
		t.Errorf("空 uid 列表应退化为 off: %s", s)
	}
	if s := NormalizeScope(Scope{Kind: ScopeUID, UIDs: []int{10002, 0, 10001, 10002}}); s.String() != "uid:10001,10002" {
		t.Errorf("规范化失败: %s", s)
	}
	if s := NormalizeScope(Scope{Kind: ScopeAll, UIDs: []int{1}}); s.Kind != ScopeAll || len(s.UIDs) != 0 {
		t.Errorf("all 不应携带 uid: %+v", s)
	}
	m, _ := newTestManager(t, newFake(), true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeOff}); err != nil {
		t.Fatalf("off 的 Apply 等同于 Remove: %v", err)
	}
}

// Concurrency smoke test for the read paths and counters. The data plane itself
// is single-writer (the daemon loop), but Status/Probe may be called from the
// control connection and the CLI at the same time.
func TestConcurrentStatusAndCounters(t *testing.T) {
	f := newFake()
	m, _ := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				if _, err := m.Status(ctx()); err != nil {
					t.Errorf("Status: %v", err)
				}
				_ = m.Reads()
				_ = m.Writes()
				_ = m.WriteLog()
				if _, trunc := events.ParseBuffer([]byte{}, events.OwnedResources()); trunc {
					t.Errorf("空缓冲不应截断")
				}
				c := events.NewCoalescer()
				c.Add(events.KindLink, time.Now(), false)
				c.Drain()
			}
		}(i)
	}
	wg.Wait()
}

// realIptablesOutput is a captured `iptables -t mangle -S` style listing: the
// tcp/udp match modules are printed explicitly, conntrack states are printed in
// the kernel's own order, hex literals are zero padded and option aliases may
// appear. Comparison must treat all of these as the same rule.
const realIptablesOutput = `-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N NSB_OUT
-N NSB_PRE
-A PREROUTING -i lo -m mark --mark 0X10000000/0X10000000 -j NSB_PRE
-A OUTPUT -p tcp -m tcp -j NSB_OUT
-A OUTPUT -p udp -m udp -j NSB_OUT
-A NSB_PRE -p tcp -m tcp -j TPROXY --on-port 7893 --on-ip 127.0.0.1 --tproxy-mark 0X10000000/0X10000000
-A NSB_PRE -p udp -m udp -j TPROXY --on-port 7893 --on-ip 127.0.0.1 --tproxy-mark 0x10000000/0x10000000
-A NSB_OUT -o lo -j RETURN
-A NSB_OUT -m conntrack --ctstate INVALID -j RETURN
-A NSB_OUT -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j RETURN
-A NSB_OUT -m owner --uid-owner 0 --gid-owner 17999 -j RETURN
-A NSB_OUT -m owner --uid-owner 1001 -j RETURN
-A NSB_OUT -d 127.0.0.0/8 -j RETURN
-A NSB_OUT -p tcp -m tcp --dport 53 -m conntrack --ctstate NEW -j CONNMARK --set-xmark 0X10000000/0X10000000
-A NSB_OUT -p tcp -m tcp --dport 53 -m connmark --mark 0x10000000/0x10000000 -j MARK --set-xmark 0x10000000/0x10000000
-A NSB_OUT -p tcp -m tcp --destination-port 53 -j RETURN
-A NSB_OUT -p udp -m udp --dport 53 -m conntrack --ctstate NEW -j CONNMARK --set-xmark 0x10000000/0x10000000
-A NSB_OUT -p udp -m udp --dport 53 -m connmark --mark 0x10000000/0x10000000 -j MARK --set-xmark 0x10000000/0x10000000
-A NSB_OUT -p udp -m udp --dport 53 -j RETURN
-A NSB_OUT -m owner --uid-owner 1000 -j RETURN
-A NSB_OUT -m owner --uid-owner 1010 -j RETURN
-A NSB_OUT -m owner --uid-owner 1073 -j RETURN
-A NSB_OUT -d 0.0.0.0/8 -j RETURN
-A NSB_OUT -d 169.254.0.0/16 -j RETURN
-A NSB_OUT -d 224.0.0.0/4 -j RETURN
-A NSB_OUT -d 240.0.0.0/4 -j RETURN
-A NSB_OUT -p udp -m udp --dport 67:68 -j RETURN
-A NSB_OUT -d 192.168.1.0/24 -j RETURN
-A NSB_OUT -m conntrack --ctstate NEW -j CONNMARK --set-xmark 0x10000000/0x10000000
-A NSB_OUT -m connmark --mark 0x10000000/0x10000000 -j MARK --set-xmark 0x10000000/0x10000000
`

func TestNormalizationAcceptsRealIptablesOutput(t *testing.T) {
	snap, err := ParseMangle(realIptablesOutput)
	if err != nil {
		t.Fatalf("解析真机快照失败: %v", err)
	}
	p := Params{Mark: "0x10000000", Table: 7100, Pref: PrefMin, Port: TProxyPort, V4: true, V6: true,
		Scope: Scope{Kind: ScopeAll}, LAN4: []string{"192.168.1.0/24"}}
	// Every modelled rule must be found in the real listing.
	for _, chain := range []struct {
		name  string
		rules [][]string
	}{
		{ChainOut, OutRules(p, 4)},
		{ChainPre, PreRules(p, 4)},
	} {
		got := snap.Rules(chain.name)
		if len(got) != len(chain.rules) {
			t.Fatalf("%s 规则数不符: 实际 %d 期望 %d", chain.name, len(got), len(chain.rules))
		}
		for i, want := range chain.rules {
			if normalizeRule(ruleLine(chain.name, got[i])) != normalizeRule(ruleLine(chain.name, want)) {
				t.Errorf("%s 第 %d 条不等价:\n 实际 %s\n 期望 %s", chain.name, i+1,
					normalizeRule(ruleLine(chain.name, got[i])), normalizeRule(ruleLine(chain.name, want)))
			}
		}
	}
	// Hooks printed with the implicit "-m tcp"/"-m udp" must match too.
	for _, line := range HookOutLines(p) {
		if !mangleHasLine(snap, "OUTPUT", line) {
			t.Errorf("OUTPUT 跳转未识别: %s", line)
		}
	}
	if !mangleHasLine(snap, "PREROUTING", HookPreLine(p)) {
		t.Error("PREROUTING 跳转未识别")
	}
	// Semantics are still compared: a different mark or a reordered chain fails.
	bad := strings.Replace(realIptablesOutput, "-A NSB_OUT -m conntrack --ctstate NEW -j CONNMARK --set-xmark 0x10000000/0x10000000",
		"-A NSB_OUT -m conntrack --ctstate NEW -j CONNMARK --set-xmark 0x20000000/0x20000000", 1)
	snapBad, err := ParseMangle(bad)
	if err != nil {
		t.Fatal(err)
	}
	if normalizeRule(ruleLine(ChainOut, snapBad.Rules(ChainOut)[len(snapBad.Rules(ChainOut))-2])) ==
		normalizeRule(ruleLine(ChainOut, OutRules(p, 4)[len(OutRules(p, 4))-2])) {
		t.Error("mark 差异未被识别")
	}
	// A bare value is a full-mask write (iptables stores --set-mark X as
	// --set-xmark X/0xffffffff): it rewrites every bit, while X/X keeps the bits
	// outside the mask. The two intents must never compare equal.
	if normalizeMarkSpec("0x10000000") != normalizeMarkSpec("0x10000000/0xffffffff") {
		t.Error("裸值应归一化为全掩码写法")
	}
	if normalizeMarkSpec("0x10000000") == normalizeMarkSpec("0x10000000/0x10000000") {
		t.Error("全掩码写与保留其它位的写不得视为等价")
	}
	if normalizeMarkSpec("0x10000000/0x0000ff00") == normalizeMarkSpec("0x10000000/0x10000000") {
		t.Error("不同掩码不得视为等价")
	}
	// --set-mark X is the same kernel write as --set-xmark X/0xffffffff.
	if normalizeRule("-A X -j MARK --set-mark 0x10000000") != normalizeRule("-A X -j MARK --set-xmark 0x10000000/0xffffffff") {
		t.Error("--set-mark 应等价于 --set-xmark 全掩码写法")
	}
	if normalizeRule("-A X -j MARK --set-xmark 0x10000000/0xffffffff") == normalizeRule("-A X -j MARK --set-xmark 0x10000000/0x10000000") {
		t.Error("--set-mark 不得与保留其它位的 xmark 视为等价")
	}
	// Alias and state-order folding.
	if normalizeRule("-A NSB_OUT -p udp -m udp --destination-port 53 -j RETURN") !=
		normalizeRule("-A NSB_OUT -p udp --dport 53 -j RETURN") {
		t.Error("--destination-port 别名未归一化")
	}
	if normalizeRule("-A X -m conntrack --state RELATED,ESTABLISHED -j RETURN") !=
		normalizeRule("-A X -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN") {
		t.Error("--state 别名或状态顺序未归一化")
	}
	// Dropping an implicit match module must not drop a real match.
	if normalizeRule("-A X -p tcp -m tcp --dport 53 -j RETURN") ==
		normalizeRule("-A X -p tcp -m owner --uid-owner 0 -j RETURN") {
		t.Error("不同规则被误判为等价")
	}
}

// Real iptables output must also be accepted by the read-back verification and
// by the teardown content check.
func TestApplyVerifyAndTeardownWithRealPrinting(t *testing.T) {
	f := newFake()
	// Make the fake print rules the way iptables does: explicit -m tcp/-m udp.
	f.realPrint = true
	m, lease := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply 在真机打印格式下失败: %v", err)
	}
	st, _ := m.Status(ctx())
	if !st.Up() {
		t.Fatalf("真机打印格式应判为 up: %s %v", st.State, st.Detail)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("真机打印格式下撤销失败: %v", err)
	}
	if l, _ := LoadLease(lease); l != nil {
		t.Fatal("租约未删除")
	}
}

// The second OUTPUT jump failing must roll back the first one as well.
func TestSecondOutputHookFailureRollsBackFirst(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	f.writeFail = " -p udp -j " + ChainOut
	err := m.Apply(ctx(), Scope{Kind: ScopeAll})
	if err == nil {
		t.Fatal("第二条 OUTPUT 跳转失败时必须报错")
	}
	if l, _ := LoadLease(lease); l != nil {
		t.Fatalf("回滚完成不应保留租约: %s", l.Describe())
	}
	if ruleIndex(f.chains[4]["OUTPUT"], "-j "+ChainOut) >= 0 {
		t.Fatalf("第一条 OUTPUT 跳转未回滚: %v", f.chains[4]["OUTPUT"])
	}
	if ruleIndex(f.chains[6]["OUTPUT"], "-j "+ChainOut) >= 0 {
		t.Fatalf("IPv6 OUTPUT 跳转未回滚: %v", f.chains[6]["OUTPUT"])
	}
	if _, ok := f.chains[4][ChainOut]; ok {
		t.Fatal("NSB_OUT 链残留")
	}
	// A partial teardown must only drop the jump its own key recorded.
	f.writeFail = ""
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("重新启用失败: %v", err)
	}
	l, _ := LoadLease(lease)
	if !l.Owns("4OUTTCP") || !l.Owns("4OUTUDP") || !l.Owns("4PREHOOK") {
		t.Fatalf("两条 OUTPUT 与 PREROUTING 跳转都必须逐条记账: %v", l.Owned)
	}
}
