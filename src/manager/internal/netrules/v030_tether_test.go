package netrules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Tether takeover: Apply / Status / Remove
// ---------------------------------------------------------------------------

// Scenario: hotspot + USB share active on a dual-stack classic data plane. Both
// families get their tether chain with one TPROXY rule per shared interface and
// one PREROUTING entry per interface next to the loopback hook, the lease
// records the takeover and its interfaces, Status verifies it and Remove leaves
// zero residue.
func TestTetherApplyStatusRemoveDualStack(t *testing.T) {
	f := newFake()
	f.linkOut = linkListWithShare()
	m, lease := newTetherManager(t, f, false)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, err := LoadLease(lease)
	if err != nil || l == nil {
		t.Fatalf("租约缺失: %v", err)
	}
	if !l.Tether || !equalStrings(l.TetherIfaces, sharedIfaces) {
		t.Fatalf("租约应记录共享接管与接口列表: %s", l.Describe())
	}
	if !l.Owns("4TETHER") || !l.Owns("6TETHER") {
		t.Fatalf("两族都必须记录共享接管所有权: %v", l.Owned)
	}
	// A lease written by this version must be readable again verbatim (the new
	// fields are journalled and checksummed like every other field).
	if err := l.Validate(); err != nil {
		t.Fatalf("携带共享接管的租约必须可校验: %v", err)
	}
	for _, ver := range []int{4, 6} {
		chain := TetherChain(ver)
		rules := chainOf(f, ver, chain)
		lan := []string{"192.168.1.0/24"}
		if ver == 6 {
			lan = []string{"fd00:1::/64"}
		}
		blockLen := tetherBlockLen(ver, 1)
		if len(rules) != len(sharedIfaces)*blockLen {
			t.Fatalf("v%d %s 应有 %d 条规则（%d 接口 × %d 条），实际 %d: %v", ver, chain,
				len(sharedIfaces)*blockLen, len(sharedIfaces), blockLen, len(rules), rules)
		}
		for i, iface := range sharedIfaces {
			got := rules[i*blockLen : (i+1)*blockLen]
			want := tetherBlock(iface, ver, lan, lan)
			if !equalRules(got, want) {
				t.Errorf("v%d %s 接口 %s 的规则块不符:\n got=%v\nwant=%v", ver, chain, iface, got, want)
			}
		}
		// PREROUTING: one loopback entry into NSB_PRE plus one entry per shared
		// interface; both coexist.
		pre := hookLines(f, ver, "PREROUTING")
		lo, tethered := 0, map[string]int{}
		for _, line := range pre {
			if strings.Contains(line, "-j "+ChainPre) {
				lo++
				continue
			}
			if strings.HasSuffix(line, "-j "+chain) {
				for _, iface := range sharedIfaces {
					if strings.Contains(line, "-i "+iface+" ") {
						tethered[iface]++
					}
				}
			}
		}
		if lo != 1 {
			t.Errorf("v%d PREROUTING 应有 1 条 loopback 跳转，实际 %d: %v", ver, lo, pre)
		}
		for _, iface := range sharedIfaces {
			if tethered[iface] != 1 {
				t.Errorf("v%d PREROUTING 应在接口 %s 上有 1 条共享接管入口，实际 %d: %v", ver, iface, tethered[iface], pre)
			}
		}
		// The management interfaces never appear in any of our objects (the
		// loopback entry into NSB_PRE is expected and not part of the takeover).
		for _, line := range append(pre, chainRulesAsLines(rules)...) {
			if strings.Contains(line, "-j "+ChainPre) {
				continue
			}
			for _, bad := range []string{"-i lo ", "-i wlan0 ", "-i wlan1 ", "-i rmnet_data0 ",
				"-i rmnet0 ", "-i eth0 ", "-i eth1 ", "-i dummy0 ", "-i ifb0 "} {
				if strings.Contains(line, bad) {
					t.Errorf("v%d 管理接口 %s 不得出现在共享接管中: %s", ver, bad, line)
				}
			}
		}
		// OUTPUT hooks are untouched: the share takeover is an ingress path.
		for _, r := range chainOf(f, ver, "OUTPUT") {
			if jumpTarget(r) == chain {
				t.Errorf("v%d OUTPUT 不得跳共享接管链: %v", ver, r)
			}
		}
	}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.Up() {
		t.Fatalf("接管后状态应为 up，实际 %s: %v", st.State, st.Detail)
	}
	if !st.Tether || !equalStrings(st.TetherIfaces, sharedIfaces) {
		t.Fatalf("状态应报告共享接管与接口: %+v", st)
	}
	if !st.V4.Tether || !st.V6.Tether {
		t.Fatalf("两族都应核验共享接管: v4=%+v v6=%+v", st.V4, st.V6)
	}

	// Drift 1: one junction entry removed → missing, and the tether verdict is
	// downgraded on its own.
	saved := chainOf(f, 4, "PREROUTING")
	var without [][]string
	for _, r := range saved {
		if jumpTarget(r) == ChainTether && strings.Contains(strings.Join(r, " "), "-i ap0") {
			continue
		}
		without = append(without, r)
	}
	f.chains[4]["PREROUTING"] = without
	st, _ = m.Status(ctx())
	if st.Up() || st.V4.Tether || st.V4.Problem != ProblemMissing ||
		!strings.Contains(strings.Join(st.Detail, " "), "共享接管跳转缺失") {
		t.Fatalf("缺少共享接管入口时应报 missing: %s %+v %v", st.State, st.V4, st.Detail)
	}
	f.chains[4]["PREROUTING"] = saved

	// Drift 2: a duplicated entry → damaged, never healthy.
	f.chains[4]["PREROUTING"] = append([][]string{append([]string{}, saved[0]...)}, saved...)
	st, _ = m.Status(ctx())
	if st.Up() || st.V4.Tether || st.V4.Problem != ProblemDamaged {
		t.Fatalf("重复的共享接管入口应报 damaged: %s %+v", st.State, st.V4)
	}
	f.chains[4]["PREROUTING"] = saved

	// Drift 3: a modified rule inside the tether chain → damaged.
	chain4 := chainOf(f, 4, ChainTether)
	chain4[0] = []string{"-i", "ap0", "-j", "ACCEPT"}
	f.chains[4][ChainTether] = chain4
	st, _ = m.Status(ctx())
	if st.Up() || st.V4.Tether || st.V4.Rules || st.V4.Problem != ProblemDamaged {
		t.Fatalf("被改动的共享接管链应报 damaged: %s %+v", st.State, st.V4)
	}
	f.chains[4][ChainTether] = append([][]string{}, TetherRules(l.Params(), 4)...)
	st, _ = m.Status(ctx())
	if !st.Up() {
		t.Fatalf("恢复规则后状态应回到 up: %s %v", st.State, st.Detail)
	}

	// A second Apply with the same intent writes nothing (verified no-op).
	f.calls = nil
	m.ResetCounters()
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("无变化 Apply: %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("无变化时不得重写: %v", w)
	}

	// Teardown: the PREROUTING entries go before the chain they reference.
	f.calls = nil
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	writes := f.writeCommands()
	firstDelHook, flushTether := -1, -1
	for i, c := range writes {
		if strings.Contains(c, "-D PREROUTING") && strings.Contains(c, "-j "+TetherChain(4)) {
			if firstDelHook < 0 {
				firstDelHook = i
			}
		}
		if strings.Contains(c, "-F "+TetherChain(4)) {
			flushTether = i
		}
	}
	if firstDelHook < 0 || flushTether < 0 || firstDelHook > flushTether {
		t.Fatalf("共享接管必须先摘跳转再删链: firstDelHook=%d flush=%d writes=%v", firstDelHook, flushTether, writes)
	}
	if l2, err := LoadLease(lease); err != nil || l2 != nil {
		t.Fatalf("撤销后不应保留租约: %v %v", l2, err)
	}
	noOwnResidue(t, m, f)
	st, _ = m.Status(ctx())
	if st.State != "down" {
		t.Fatalf("撤销后状态应为 down，实际 %s", st.State)
	}
}

// chainRulesAsLines renders rules as literal text.
func chainRulesAsLines(rules [][]string) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, strings.Join(r, " "))
	}
	return out
}

// Scenario: tether enabled but no shared interface detected. That is not an
// error: nothing is created, the lease records the intent with an empty list,
// and the takeover appears as soon as an interface does, and disappears again
// when it goes away.
func TestTetherNoInterfaceIsSafe(t *testing.T) {
	f := newFake() // default link list: lo, wlan0, rmnet_data0 only
	m, lease := newTetherManager(t, f, false)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("没有共享接口时 Apply 不得报错: %v", err)
	}
	l, _ := LoadLease(lease)
	if l == nil || !l.Tether || len(l.TetherIfaces) != 0 {
		t.Fatalf("租约应记录意图与空接口列表: %v", l)
	}
	if l.Owns("4TETHER") || l.Owns("6TETHER") {
		t.Fatalf("没有接口不得记录共享接管所有权: %v", l.Owned)
	}
	for _, ver := range []int{4, 6} {
		if own := ownChainsOf(f, ver); strings.Contains(strings.Join(own, ","), "TETHER") {
			t.Fatalf("v%d 不应创建共享接管链: %v", ver, own)
		}
		if pre := chainOf(f, ver, "PREROUTING"); len(pre) != 1 {
			t.Fatalf("v%d PREROUTING 应只有 loopback 入口: %v", ver, pre)
		}
	}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() || !st.Tether || len(st.TetherIfaces) != 0 || !st.V4.Tether || !st.V6.Tether {
		t.Fatalf("没有接口时的状态应正常: %s %+v %v", st.State, st, st.Detail)
	}

	// The hotspot comes up: the takeover is committed by a rebuild and appears.
	f.linkOut += linkLine(20, "ap0") + linkLine(21, "usb0")
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("共享接口出现后 Apply: %v", err)
	}
	l, _ = LoadLease(lease)
	if !equalStrings(l.TetherIfaces, []string{"ap0", "usb0"}) || !l.Owns("4TETHER") || !l.Owns("6TETHER") {
		t.Fatalf("接口出现后租约应记录并接管: %v", l)
	}
	for _, ver := range []int{4, 6} {
		if rules, want := chainOf(f, ver, TetherChain(ver)), TetherRules(l.Params(), ver); !equalRules(rules, want) {
			t.Fatalf("v%d 共享接管链应有 2 个接口块: %v", ver, rules)
		}
		if pre := chainOf(f, ver, "PREROUTING"); len(pre) != 3 {
			t.Fatalf("v%d PREROUTING 应为 1 loopback + 2 共享入口: %v", ver, pre)
		}
	}
	st, _ = m.Status(ctx())
	if !st.Up() || !equalStrings(st.TetherIfaces, []string{"ap0", "usb0"}) {
		t.Fatalf("接口出现后状态应为 up: %s %+v %v", st.State, st, st.Detail)
	}

	// One interface goes away, one stays: the chain is rewritten to match.
	f.linkOut = linkListWithShare() // ap0 .. usb0 (5 interfaces)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("接口变化后 Apply: %v", err)
	}
	l, _ = LoadLease(lease)
	if !equalStrings(l.TetherIfaces, sharedIfaces) {
		t.Fatalf("接口变化后租约应记录新的列表: %v", l.TetherIfaces)
	}
	st, _ = m.Status(ctx())
	if !st.Up() {
		t.Fatalf("接口变化后状态应为 up: %s %v", st.State, st.Detail)
	}

	// Every interface goes away: the tether objects disappear, nothing else is
	// touched, the lease keeps the intent with an empty list.
	f.linkOut = linkLine(1, "lo") + linkLine(2, "wlan0") + linkLine(3, "rmnet_data0")
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("接口全部消失后 Apply: %v", err)
	}
	l, _ = LoadLease(lease)
	if !l.Tether || len(l.TetherIfaces) != 0 || l.Owns("4TETHER") || l.Owns("6TETHER") {
		t.Fatalf("接口消失后租约应只保留意图: %v", l)
	}
	for _, ver := range []int{4, 6} {
		if own := ownChainsOf(f, ver); strings.Contains(strings.Join(own, ","), "TETHER") {
			t.Fatalf("v%d 接口消失后不得残留共享接管链: %v", ver, own)
		}
		if pre := chainOf(f, ver, "PREROUTING"); len(pre) != 1 {
			t.Fatalf("v%d 接口消失后 PREROUTING 应只剩 loopback 入口: %v", ver, pre)
		}
	}
	st, _ = m.Status(ctx())
	if !st.Up() || !st.Tether || len(st.TetherIfaces) != 0 {
		t.Fatalf("接口消失后状态应为 up: %s %+v %v", st.State, st, st.Detail)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	noOwnResidue(t, m, f)
}

// Scenario: hybrid mode with the share takeover. IPv4 NSB_PRE keeps only the
// UDP TPROXY rule, the nat redirect hook exists once, and the tether chain is
// installed unchanged in both families.
func TestTetherHybridDataPlane(t *testing.T) {
	f := newFake()
	f.linkOut = linkListWithShare()
	m, lease := newTetherManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, _ := LoadLease(lease)
	if l == nil || !l.Hybrid || !l.Tether || !equalStrings(l.TetherIfaces, sharedIfaces) {
		t.Fatalf("租约应为混合 + 共享接管: %v", l)
	}
	if pre := chainOf(f, 4, ChainPre); len(pre) != 1 || !strings.Contains(strings.Join(pre[0], " "), "-p udp") {
		t.Fatalf("混合模式 v4 NSB_PRE 只应有 UDP TPROXY: %v", pre)
	}
	if pre := chainOf(f, 6, ChainPre); len(pre) != 2 {
		t.Fatalf("混合模式 v6 NSB_PRE 应保持 TCP/UDP: %v", pre)
	}
	// IPv4 hybrid: the mangle tether chain takes UDP only, TCP moves to the nat
	// chain NSB_TETHER_NAT; IPv6 keeps TCP+UDP TPROXY.
	if rules, want := chainOf(f, 4, ChainTether), TetherRules(l.Params(), 4); !equalRules(rules, want) {
		t.Fatalf("混合模式 v4 共享接管链不符: %v", rules)
	}
	for _, r := range chainOf(f, 4, ChainTether) {
		if jumpTarget(r) == "TPROXY" && (!hasProtoMatch(r) || !containsToken(r, "udp")) {
			t.Fatalf("混合模式 v4 共享接管链只能有 UDP TPROXY: %v", r)
		}
	}
	if rules, want := chainOf(f, 6, ChainTether6), TetherRules(l.Params(), 6); !equalRules(rules, want) {
		t.Fatalf("混合模式 v6 共享接管链不符: %v", rules)
	}
	if !l.Owns("4TETHERNAT") {
		t.Fatalf("混合模式共享接管必须记录 nat 所有权: %v", l.Owned)
	}
	if got, want := natChainOf(f, ChainTetherNat), TetherNatRules(l.Params()); !equalRules(got, want) {
		t.Fatalf("混合模式共享接管 nat 链不符:\n got=%v\nwant=%v", got, want)
	}
	// One nat PREROUTING entry per shared interface, -p tcp only, and none of
	// them in the mangle table.
	natPre := map[string]int{}
	for _, line := range natHookLines(f, "PREROUTING") {
		natPre["-A PREROUTING "+line]++
	}
	for _, line := range HookTetherNatLines(l.Params()) {
		if natPre[line] != 1 {
			t.Fatalf("nat PREROUTING 应有 1 条共享接管入口 %q，实际 %d: %v", line, natPre[line], natPre)
		}
	}
	for _, line := range hookLines(f, 4, "PREROUTING") {
		if strings.Contains(line, ChainTetherNat) {
			t.Fatalf("共享接管 nat 入口不得出现在 mangle PREROUTING: %s", line)
		}
	}
	natCount := 0
	for _, r := range f.nat[NatHookChain] {
		if natRuleTargetsRedirectPort(r) {
			natCount++
		}
	}
	if natCount != 1 {
		t.Fatalf("混合模式应只有一条 nat 重定向规则，实际 %d", natCount)
	}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() || !st.V4.Nat || !st.V4.Tether || !st.V6.Tether {
		t.Fatalf("混合 + 共享接管状态不符: %s %+v %v", st.State, st, st.Detail)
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

// Scenario: exclude scope and the share takeover together (dual stack, classic).
// Both new objects are owned, verified and removed together.
func TestTetherScopeExcludeCombined(t *testing.T) {
	f := newFake()
	f.linkOut = linkListWithShare()
	m, lease := newTetherManager(t, f, false)
	if err := m.Apply(ctx(), Scope{Kind: ScopeExclude, UIDs: []int{10001, 10002}}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, _ := LoadLease(lease)
	if l.Scope.Kind != ScopeExclude || !l.Tether {
		t.Fatalf("租约应同时记录排除范围与共享接管: %v", l.Describe())
	}
	for _, key := range []string{"4UID", "6UID", "4TETHER", "6TETHER"} {
		if !l.Owns(key) {
			t.Fatalf("租约缺少所有权项 %s: %v", key, l.Owned)
		}
	}
	for _, ver := range []int{4, 6} {
		uidRules := chainOf(f, ver, ChainUID)
		if len(uidRules) != 3 || strings.Join(uidRules[2], " ") != "-j "+ChainOut {
			t.Fatalf("v%d 排除调度链不符: %v", ver, uidRules)
		}
		if rules, want := chainOf(f, ver, TetherChain(ver)), TetherRules(l.Params(), ver); !equalRules(rules, want) {
			t.Fatalf("v%d 共享接管链不符: %v", ver, rules)
		}
	}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() || st.Scope != "exclude:10001,10002" || !st.Tether {
		t.Fatalf("排除 + 共享接管状态不符: %s scope=%s %+v %v", st.State, st.Scope, st, st.Detail)
	}
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	noOwnResidue(t, m, f)
}

// ---------------------------------------------------------------------------
// Compatibility, residue, conflicts and rollback
// ---------------------------------------------------------------------------

// leaseV027 mirrors the lease document of the previous release, field for field
// and tag for tag. Its marshalled payload is what the old checksum was computed
// over, so comparing it with the payload of the current struct proves that an
// old lease stays readable.
type leaseV027 struct {
	Version        int      `json:"version"`
	Model          int      `json:"model,omitempty"`
	State          string   `json:"state"`
	Mark           string   `json:"mark"`
	Table          int      `json:"table"`
	Pref           int      `json:"pref"`
	Port           int      `json:"port"`
	V4             bool     `json:"v4"`
	V6             bool     `json:"v6"`
	Scope          Scope    `json:"scope"`
	LAN4           []string `json:"lan4,omitempty"`
	LAN6           []string `json:"lan6,omitempty"`
	Hybrid         bool     `json:"hybrid,omitempty"`
	CoreStartTicks uint64   `json:"core_start_ticks,omitempty"`
	Owned          []string `json:"owned"`
	CreatedAt      int64    `json:"created_at"`
	Checksum       string   `json:"checksum,omitempty"`
}

func TestTetherLeaseBackwardCompatibility(t *testing.T) {
	old := leaseV027{
		Version: LeaseVersion, Model: LeaseModel, State: LeaseActive,
		Mark: "0x10000000", Table: 7100, Pref: PrefMin, Port: TProxyPort,
		V4: true, V6: true, Scope: Scope{Kind: ScopeUID, UIDs: []int{10001, 10002}},
		LAN4: []string{"192.168.1.0/24"}, LAN6: []string{"fd00:1::/64"},
		CoreStartTicks: fakeCoreTicks,
		Owned: []string{"4OUT", "4OUTTCP", "4OUTUDP", "4PRE", "4PREHOOK", "4ROUTE", "4RULE", "4UID",
			"6OUT", "6OUTTCP", "6OUTUDP", "6PRE", "6PREHOOK", "6ROUTE", "6RULE", "6UID"},
		CreatedAt: 1700000000,
	}
	old.Checksum = ""
	body, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	old.Checksum = hex.EncodeToString(sum[:])
	// A lease written by the previous release and signed with its own payload.
	data, err := json.MarshalIndent(old, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "netrules-lease.json")
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := LoadLease(path)
	if err != nil || l == nil {
		t.Fatalf("旧版租约必须仍可读取并通过校验: %v", err)
	}
	if l.Tether || len(l.TetherIfaces) != 0 {
		t.Fatalf("旧版租约不得被解读出共享接管: %s", l.Describe())
	}
	// The payload of the current struct is byte-identical for an old lease:
	// that is exactly why the new fields carry omitempty.
	cur := &Lease{
		Version: old.Version, Model: old.Model, State: old.State, Mark: old.Mark, Table: old.Table,
		Pref: old.Pref, Port: old.Port, V4: old.V4, V6: old.V6, Scope: old.Scope,
		LAN4: old.LAN4, LAN6: old.LAN6, CoreStartTicks: old.CoreStartTicks,
		Owned: old.Owned, CreatedAt: old.CreatedAt,
	}
	curBody, err := cur.payload()
	if err != nil {
		t.Fatal(err)
	}
	if string(curBody) != string(body) {
		t.Fatalf("旧租约的载荷必须逐字节相同:\n cur=%s\n old=%s", curBody, body)
	}
	if strings.Contains(string(curBody), "tether") {
		t.Fatalf("未开启共享接管时载荷不得出现共享字段: %s", curBody)
	}
	// A lease of this version that carries the share takeover round-trips
	// through the file and keeps its checksum.
	f := newFake()
	f.linkOut = linkListWithShare()
	m, leasePath := newTetherManager(t, f, false)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	raw, err := os.ReadFile(leasePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"tether": true`) || !strings.Contains(string(raw), `"tether_ifaces"`) {
		t.Fatalf("新租约必须记录共享接管: %s", raw)
	}
	l2, err := LoadLease(leasePath)
	if err != nil || l2 == nil || !l2.Tether || !equalStrings(l2.TetherIfaces, sharedIfaces) {
		t.Fatalf("新租约重新读取后不符: %v %v", l2, err)
	}
	// The retired uid layout is still recognised while the share takeover is
	// configured: the new option never widens what this version is willing to
	// touch.
	f2 := newFake()
	legacyPath, _ := legacyUIDLease(t)
	m2, _ := newTestManager(t, f2, true)
	m2.leasePath = legacyPath
	m2.tether = true
	if err := m2.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
		t.Fatal("旧版分应用租约仍必须被拒绝接管")
	} else if ne, ok := err.(*Error); !ok || ne.Kind != KindUnsupported {
		t.Fatalf("旧版分应用租约应报 unsupported，实际 %v", err)
	}
	if len(f2.writeCommands()) != 0 {
		t.Fatalf("拒绝旧布局时不得写入: %v", f2.writeCommands())
	}
}

// validateLease builds a signed lease, runs Validate and returns the verdict.
func validateLease(t *testing.T, mutate func(l *Lease)) error {
	t.Helper()
	l := &Lease{
		Version: LeaseVersion, Model: LeaseModel, State: LeaseActive,
		Mark: "0x10000000", Table: 7100, Pref: PrefMin, Port: TProxyPort,
		V4: true, V6: true, Scope: Scope{Kind: ScopeAll},
		Owned: []string{"4OUT"}, CreatedAt: 1700000000,
	}
	if mutate != nil {
		mutate(l)
	}
	if err := l.Sign(); err != nil {
		t.Fatal(err)
	}
	return l.Validate()
}

// Every new ownership item and field is validated like the existing ones: an
// unprovable combination is refused instead of being guessed.
func TestTetherLeaseValidate(t *testing.T) {
	if err := validateLease(t, func(l *Lease) {
		l.Owned = []string{"4OUT", "4TETHER"}
	}); err == nil {
		t.Error("未声明共享接管却记录 4TETHER 必须被拒绝")
	}
	if err := validateLease(t, func(l *Lease) {
		l.Tether = true
		l.Owned = []string{"4OUT", "4TETHER"}
	}); err == nil {
		t.Error("记录 4TETHER 却没有接口列表必须被拒绝")
	}
	if err := validateLease(t, func(l *Lease) {
		l.TetherIfaces = []string{"ap0"}
	}); err == nil {
		t.Error("未声明共享接管却记录接口必须被拒绝")
	}
	if err := validateLease(t, func(l *Lease) {
		l.Tether = true
		l.TetherIfaces = []string{"ap 0"}
	}); err == nil {
		t.Error("非法接口名必须被拒绝")
	}
	if err := validateLease(t, func(l *Lease) {
		l.Tether = true
		l.TetherIfaces = []string{"ap0", "usb0"}
		l.Owned = []string{"4OUT", "4TETHER", "6OUT", "6TETHER"}
	}); err != nil {
		t.Errorf("合法的共享接管租约必须通过校验: %v", err)
	}
	// Tether on with no interface at all is a valid record.
	if err := validateLease(t, func(l *Lease) {
		l.Tether = true
	}); err != nil {
		t.Errorf("开启共享接管但没有接口应合法: %v", err)
	}
	// Exclude scope needs UIDs, and its dispatch chain needs the scope.
	if err := validateLease(t, func(l *Lease) {
		l.Scope = Scope{Kind: ScopeExclude}
	}); err == nil {
		t.Error("排除范围为空必须被拒绝")
	}
	if err := validateLease(t, func(l *Lease) {
		l.Scope = Scope{Kind: ScopeExclude, UIDs: []int{10001}}
		l.Owned = []string{"4OUT", "4UID"}
	}); err != nil {
		t.Errorf("合法的排除范围租约必须通过校验: %v", err)
	}
	if err := validateLease(t, func(l *Lease) {
		l.Owned = []string{"4OUT", "4UID"}
	}); err == nil {
		t.Error("全部接管却记录 NSB_UID 所有权必须被拒绝")
	}
	if err := validateLease(t, func(l *Lease) {
		l.Scope = Scope{Kind: ScopeUID, UIDs: []int{10001}}
		l.Model = 0
		l.Owned = []string{"4OUT"}
	}); err != nil {
		t.Errorf("旧模型 stamp 的租约仍应可读取: %v", err)
	}
}

// A leftover tether chain without a lease is an unowned residue: reported, never
// deleted, and the next Apply refuses to guess.
func TestTetherResidueWithoutLease(t *testing.T) {
	f := newFake()
	f.linkOut = linkListWithShare()
	f.chains[4][ChainTether] = [][]string{
		{"-i", "ap0", "-j", "TPROXY", "--on-ip", "127.0.0.1", "--on-port", "7893", "--tproxy-mark", "0x10000000/0x10000000"},
	}
	f.chains[4]["PREROUTING"] = append(f.chains[4]["PREROUTING"], []string{"-i", "ap0", "-j", ChainTether})
	m, _ := newTetherManager(t, f, false)
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "orphan" || st.Problem != ProblemConflict {
		t.Fatalf("无租约的 NSB_TETHER 应报 orphan/conflict，实际 %s/%s", st.State, st.Problem)
	}
	err = m.Remove(ctx())
	if ne, ok := err.(*Error); !ok || ne.Kind != KindOrphan {
		t.Fatalf("无租约残留时 Remove 必须报 orphan，实际 %v", err)
	}
	if len(f.writeCommands()) != 0 {
		t.Fatalf("无租约时不得写入: %v", f.writeCommands())
	}
	probe, err := m.Probe(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !probe.Orphan || !strings.Contains(strings.Join(probe.OwnChains, ","), ChainTether) {
		t.Fatalf("预检应把无租约的共享接管链报为残留: %+v", probe.OwnChains)
	}
	err = m.Apply(ctx(), Scope{Kind: ScopeAll})
	if ne, ok := err.(*Error); !ok || ne.Kind != KindOrphan {
		t.Fatalf("存在无主共享接管链时 Apply 必须拒绝，实际 %v", err)
	}
	if len(f.writeCommands()) != 0 {
		t.Fatalf("残留存在时不得写入: %v", f.writeCommands())
	}
}

// Scenario: while the share takeover is active another module adds a jump into
// our tether chain. That is a coexistence conflict: the family is not healthy,
// the cleanup refuses to delete unknown references, and the lease is kept until
// a human removes the foreign rule.
func TestTetherForeignConflictStopsCleanup(t *testing.T) {
	f := newFake()
	f.linkOut = linkListWithShare()
	m, lease := newTetherManager(t, f, false)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	f.chains[4]["CUSTOM"] = [][]string{{"-i", "ap0", "-j", ChainTether}}
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if st.Up() || st.Problem != ProblemConflict {
		t.Fatalf("外部引用共享接管链应报 conflict: %s/%s %v", st.State, st.Problem, st.Detail)
	}
	if !strings.Contains(strings.Join(st.Detail, " "), "外部引用") {
		t.Fatalf("冲突详情应指明外部引用: %v", st.Detail)
	}
	err = m.Remove(ctx())
	if ne, ok := err.(*Error); !ok || ne.Kind != KindVerify {
		t.Fatalf("存在外部引用时清理必须停下，实际 %v", err)
	}
	l, _ := LoadLease(lease)
	if l == nil || l.State != LeasePartial || !l.Owns("4TETHER") {
		t.Fatalf("清理失败必须保留租约与共享接管所有权: %v", l)
	}
	if got, want := chainOf(f, 4, ChainTether), TetherRules(l.Params(), 4); !equalRules(got, want) {
		t.Fatalf("含外部引用的共享接管链不得被清空: %v", got)
	}
	// The foreign rule goes away: the resumed cleanup completes.
	delete(f.chains[4], "CUSTOM")
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("清除外部引用后应可撤销: %v", err)
	}
	if l, _ := LoadLease(lease); l != nil {
		t.Fatalf("撤销后不应保留租约: %s", l.Describe())
	}
	noOwnResidue(t, m, f)
}

// Scenario: a foreign TPROXY rule into the transparent port blocks the commit
// before the first write, exactly like it does for the classic layout.
func TestTetherForeignPortConflictBlocksApply(t *testing.T) {
	f := newFake()
	f.linkOut = linkListWithShare()
	f.chains[4]["FORWARD"] = [][]string{
		{"-i", "ap0", "-p", "tcp", "-j", "TPROXY", "--on-ip", "127.0.0.1", "--on-port", "7893", "--tproxy-mark", "0x20000000/0x20000000"},
	}
	m, lease := newTetherManager(t, f, false)
	err := m.Apply(ctx(), Scope{Kind: ScopeAll})
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindConflict {
		t.Fatalf("外部 TPROXY 占用透明端口必须报 conflict，实际 %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("冲突时不得写入任何规则: %v", w)
	}
	if l, _ := LoadLease(lease); l != nil {
		t.Fatalf("冲突时不得留下租约: %s", l.Describe())
	}
}

// Scenario: a write failure while installing the share takeover rolls the whole
// increment back: no chain, no hook, no RPDB rule, no routing table entry, no
// lease.
func TestTetherWriteFailureRollsBack(t *testing.T) {
	for _, failOn := range []string{"-N " + ChainTether, "-A " + ChainTether, "-i ap0 -j " + ChainTether} {
		t.Run(failOn, func(t *testing.T) {
			f := newFake()
			f.linkOut = linkListWithShare()
			f.writeFail = failOn
			m, lease := newTetherManager(t, f, false)
			if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
				t.Fatalf("%q 注入失败后 Apply 必须报错", failOn)
			}
			if l, err := LoadLease(lease); err != nil || l != nil {
				t.Fatalf("回退后不得留下租约: %v %v", l, err)
			}
			for _, ver := range []int{4, 6} {
				if own := ownChainsOf(f, ver); len(own) > 0 {
					t.Fatalf("回退后 v%d 不得残留自有链: %v", ver, own)
				}
				if pre := chainOf(f, ver, "PREROUTING"); len(pre) != 0 {
					t.Fatalf("回退后 v%d PREROUTING 必须为空: %v", ver, pre)
				}
			}
			f.writeFail = ""
			noOwnResidue(t, m, f)
			st, err := m.Status(ctx())
			if err != nil {
				t.Fatal(err)
			}
			if st.State != "down" {
				t.Fatalf("回退后状态应为 down，实际 %s: %v", st.State, st.Detail)
			}
		})
	}
}

// Scenario: the operator turns the share takeover off. The next Apply uses a
// manager without the option and must revoke exactly the tether objects — chain
// and PREROUTING entries — while the rest of the data plane stays untouched.
func TestTetherDisableRevokesExactly(t *testing.T) {
	f := newFake()
	f.linkOut = linkListWithShare()
	m, lease := newTetherManager(t, f, false)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// Same device, same lease, tether switched off.
	off := New(Options{
		Exec: f, LeasePath: lease, ProcRoot: procRoot(t, true),
		CorePID:   func() int { return fakeCorePID },
		CoreStart: func() uint64 { return fakeCoreTicks },
	})
	f.calls = nil
	if err := off.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("关闭共享接管 Apply: %v", err)
	}
	l, _ := LoadLease(lease)
	if l == nil || l.Tether || len(l.TetherIfaces) != 0 {
		t.Fatalf("关闭后租约不得记录共享接管: %v", l)
	}
	if l.Owns("4TETHER") || l.Owns("6TETHER") {
		t.Fatalf("关闭后不得保留共享接管所有权: %v", l.Owned)
	}
	for _, ver := range []int{4, 6} {
		if own := ownChainsOf(f, ver); strings.Contains(strings.Join(own, ","), "TETHER") {
			t.Fatalf("v%d 关闭后不得残留共享接管链: %v", ver, own)
		}
		if pre := chainOf(f, ver, "PREROUTING"); len(pre) != 1 {
			t.Fatalf("v%d 关闭后 PREROUTING 应只剩 loopback 入口: %v", ver, pre)
		}
	}
	st, err := off.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() || st.Tether || len(st.TetherIfaces) != 0 {
		t.Fatalf("关闭后状态应为 up 且无共享接管: %s %+v %v", st.State, st, st.Detail)
	}
	// Only the tether objects were touched: the classification chains, the
	// RPDB rule and the routing table were rebuilt by the same commit, but no
	// system chain and no foreign rule was ever written.
	for _, c := range f.writeCommands() {
		if strings.Contains(c, "-F OUTPUT") || strings.Contains(c, "-F PREROUTING") || strings.Contains(c, "-D INPUT") {
			t.Fatalf("关闭共享接管不得触碰系统链: %s", c)
		}
	}
	if err := off.Remove(ctx()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	noOwnResidue(t, off, f)
}
