package netrules

import (
	"strconv"
	"strings"
	"testing"
)

// countCalls counts how often a command line was issued.
func countCalls(f *fakeSystem, want string) int {
	n := 0
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == want {
			n++
		}
	}
	return n
}

// Item 7: one verification pass reuses a single read set. The same table is
// never read twice, an unchanged network is never rebuilt, and a LAN change
// rewrites only the LAN exception block.
func TestNetlinkNoChangeReadBudget(t *testing.T) {
	f := newFake()
	m, lease := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// --- 1. Status reads each object exactly once per family.
	f.calls = nil
	m.ResetCounters()
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() {
		t.Fatalf("状态应为 up: %s %v", st.State, st.Detail)
	}
	reads := m.Reads()
	if reads != 6 {
		t.Fatalf("一次 Status 应只读 6 次（每族 mangle+RPDB+路由各一次），实际 %d: %v", reads, f.calls)
	}
	for _, want := range []string{
		"iptables -t mangle -S", "ip6tables -t mangle -S",
		"ip -4 rule show", "ip -6 rule show",
		"ip -4 route show table 7100", "ip -6 route show table 7100",
	} {
		if n := countCalls(f, want); n != 1 {
			t.Fatalf("命令 %q 应只执行 1 次，实际 %d", want, n)
		}
	}
	if w := m.Writes(); w != 0 {
		t.Fatalf("Status 不得写入: %d", w)
	}

	// --- 2. A second, unchanged Status costs the same and writes nothing.
	f.calls = nil
	m.ResetCounters()
	if _, err := m.Status(ctx()); err != nil {
		t.Fatal(err)
	}
	if m.Reads() != reads {
		t.Fatalf("重复核验的读预算不一致: %d vs %d", m.Reads(), reads)
	}
	if m.Writes() != 0 {
		t.Fatalf("无变化时不得重写: %d", m.Writes())
	}

	// --- 3. Apply with the same intent is a no-op: zero writes, bounded reads.
	f.calls = nil
	m.ResetCounters()
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("无变化 Apply: %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("无变化时不得重建: %v", w)
	}
	// probe (2 mangle + 6 capability + 2 RPDB + 2 addr) plus the verification of
	// the existing lease (2 routing tables): the mangle snapshots and the RPDB
	// rules are shared between the two, so they are still read only once.
	if r := m.Reads(); r > 14 {
		t.Fatalf("无变化 Apply 的读预算超限: %d 次: %v", r, f.calls)
	}
	for _, want := range []string{
		"iptables -t mangle -S", "ip6tables -t mangle -S",
		"ip -4 rule show", "ip -6 rule show",
		"ip -4 route show table 7100", "ip -6 route show table 7100",
	} {
		if n := countCalls(f, want); n != 1 {
			t.Fatalf("一次 Apply 中 %q 应只读一次，实际 %d: %v", want, n, f.calls)
		}
	}

	// --- 4. Only the connected subnets changed: only the LAN block is written.
	f.addrOut[4] = "1: lo    inet 127.0.0.1/8 scope host lo\n" +
		"2: wlan0    inet 192.168.2.5/24 brd 192.168.2.255 scope global wlan0\n"
	f.calls = nil
	m.ResetCounters()
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("局域网变化 Apply: %v", err)
	}
	writes := f.writeCommands()
	if len(writes) == 0 {
		t.Fatal("局域网变化后必须更新例外规则")
	}
	for _, c := range writes {
		if !strings.Contains(c, "-D "+ChainOut+" -d 192.168.1.0/24 -j RETURN") &&
			!strings.Contains(c, "-I "+ChainOut+" ") {
			t.Fatalf("局域网变化只应改写例外块，出现意外写入: %s", c)
		}
		if strings.Contains(c, " -F ") || strings.Contains(c, " -X ") || strings.Contains(c, " -N ") {
			t.Fatalf("局域网变化不得重建链: %s", c)
		}
	}
	// The new subnet is inserted at its fixed position: right after the stable
	// base rules (base length + 1, 1-based).
	model := Params{Mark: "0x10000000", Table: 7100, Pref: PrefMin, Port: TProxyPort,
		V4: true, V6: true, Scope: Scope{Kind: ScopeAll}, LAN4: []string{"192.168.2.0/24"}}
	prefix, _, _ := outRulesParts(model, 4)
	wantInsert := "iptables -t mangle -I " + ChainOut + " " + strconv.Itoa(len(prefix)+1) + " -d 192.168.2.0/24 -j RETURN"
	if countCalls(f, wantInsert) != 1 {
		t.Fatalf("新子网未按固定位置插入（期望 %q）: %v", wantInsert, writes)
	}
	// v6 was unchanged: nothing was touched there.
	for _, c := range writes {
		if strings.HasPrefix(c, "ip6tables") {
			t.Fatalf("未变化的家族不得被改写: %s", c)
		}
	}
	st, err = m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() {
		t.Fatalf("局域网增量更新后状态应为 up: %s %v", st.State, st.Detail)
	}
	l, err := LoadLease(lease)
	if err != nil || l == nil {
		t.Fatalf("租约缺失: %v", err)
	}
	if len(l.LAN4) != 1 || l.LAN4[0] != "192.168.2.0/24" {
		t.Fatalf("租约未记录新的局域网子网: %v", l.LAN4)
	}
	if len(l.LAN6) != 1 || l.LAN6[0] != "fd00:1::/64" {
		t.Fatalf("租约的 IPv6 子网被改动: %v", l.LAN6)
	}
	// The old subnet is gone from NSB_OUT and the content matches the model.
	for _, r := range f.chains[4][ChainOut] {
		if strings.Contains(strings.Join(r, " "), "192.168.1.0/24") {
			t.Fatalf("旧的局域网例外未删除: %v", r)
		}
	}

	// --- 5. A changed intent (scope) still rebuilds completely.
	f.calls = nil
	m.ResetCounters()
	if err := m.Apply(ctx(), Scope{Kind: ScopeUID, UIDs: []int{10001}}); err != nil {
		t.Fatalf("范围变化 Apply: %v", err)
	}
	rebuilt := false
	for _, c := range f.writeCommands() {
		if strings.Contains(c, "-N "+ChainOut) {
			rebuilt = true
		}
	}
	if !rebuilt {
		t.Fatalf("接管范围变化必须完整重建: %v", f.writeCommands())
	}
}

// Item 7: the write journal is a fixed-capacity ring, not a growing slice.
func TestWriteLogBounded(t *testing.T) {
	if WriteLogCap != 64 {
		t.Fatalf("写日志容量应为固定的 64，实际 %d", WriteLogCap)
	}
	f := newFake()
	m, _ := newTestManager(t, f, true)
	if got := m.WriteLog(); len(got) != 0 {
		t.Fatalf("初始写日志应为空: %v", got)
	}
	for round := 0; round < 3; round++ {
		if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
			t.Fatalf("Apply(%d): %v", round, err)
		}
		if err := m.Remove(ctx()); err != nil {
			t.Fatalf("Remove(%d): %v", round, err)
		}
		// The journal records the exact argv (lock-wait guard included), so it
		// is compared with the raw write list, not the normalised one.
		all := f.rawWriteCommands()
		if len(all) <= WriteLogCap {
			t.Fatalf("前置条件失败: 写命令数 %d 应超过容量 %d", len(all), WriteLogCap)
		}
		log := m.WriteLog()
		if len(log) != WriteLogCap {
			t.Fatalf("写日志长度应固定为 %d，实际 %d", WriteLogCap, len(log))
		}
		// The ring holds exactly the newest WriteLogCap writes, in order.
		want := all[len(all)-WriteLogCap:]
		for i := range want {
			if log[i] != want[i] {
				t.Fatalf("写日志第 %d 条不符: %q != %q", i, log[i], want[i])
			}
		}
		if log[0] == all[0] {
			t.Fatalf("写日志未丢弃最旧的写入: %q", log[0])
		}
		for _, line := range log {
			if strings.Contains(line, "\n") || line == "" {
				t.Fatalf("写日志条目异常: %q", line)
			}
		}
	}
	// ResetCounters empties the journal so it can never grow unbounded.
	m.ResetCounters()
	if len(m.WriteLog()) != 0 {
		t.Fatalf("ResetCounters 后写日志应为空: %v", m.WriteLog())
	}
	// A read-only command does not enter the write journal at all.
	for i := 0; i < WriteLogCap*2; i++ {
		if _, err := m.run(ctx(), "ip", "-4", "rule", "show"); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(m.WriteLog()); n != 0 {
		t.Fatalf("读命令不得进入写日志: %d", n)
	}
}
