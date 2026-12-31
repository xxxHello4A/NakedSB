package netrules

import (
	"strconv"
	"strings"
	"testing"
)

// foreignNatConnmark is the rule the project's own compatibility test uses: an
// other module redirecting the connections it marks with 0x10000000 to its own
// port 1080. It is a foreign nat rule matching the connmark bit — not one of
// our redirects and not a redirect into our port.
func foreignNatConnmark(mark string) []string {
	return []string{"-p", "tcp", "-m", "connmark", "--mark", markSpec(mark), "-j", "REDIRECT", "--to-ports", "1080"}
}

// detailText joins every detail line of a family status for assertions.
func detailText(lines []string) string { return strings.Join(lines, " | ") }

// Scenario (review item 5): hybrid is enabled and healthy with mark
// 0x10000000; another module then adds a nat rule that uses that very connmark.
// The active lease is unchanged and the manager writes nothing, but the overlap
// is a confirmed conflict: status, probe/inspection and an explicit Apply must
// all report it against the lease's own resources instead of reporting up.
func TestCoexistForeignNatConnmarkIsConflict(t *testing.T) {
	f := newFake()
	m, leasePath := newHybridManager(t, f)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, err := LoadLease(leasePath)
	if err != nil || l == nil || l.Mark != "0x10000000" {
		t.Fatalf("前置条件失败：hybrid 租约应使用 0x10000000: %v %v", l, err)
	}
	// Healthy baseline: fully verified, nothing exclusive is claimed elsewhere.
	f.calls = nil
	m.ResetCounters()
	healthy, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !healthy.Up() || !healthy.V4.Exclusive || !healthy.V6.Exclusive {
		t.Fatalf("基线应为 up 且资源互斥: %s %+v %+v", healthy.State, healthy.V4, healthy.V6)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("核验不得写入: %v", w)
	}
	healthyReads := m.Reads()
	hooks := hookCount(f)
	// The healthy event observation is the read-budget baseline as well.
	f.calls = nil
	m.ResetCounters()
	healthyIns, err := m.Inspect(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !healthyIns.Trusted() || healthyIns.Status == nil || !healthyIns.Status.Up() {
		t.Fatalf("基线事件观测应为健康: %+v", healthyIns.Probe)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("基线事件观测不得写入: %v", w)
	}
	healthyEventReads := m.Reads()

	// The other module arrives with a rule reading our connmark.
	f.nat["OUTPUT"] = append(f.nat["OUTPUT"], foreignNatConnmark(l.Mark))

	// --- 1. Status: the verdict is a conflict naming the competing object.
	f.calls = nil
	m.ResetCounters()
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if st.Up() || st.V4.OK() || st.V4.Exclusive {
		t.Fatalf("活动租约的 connmark 被外部 nat 规则使用时不得报 up: %s %+v", st.State, st.V4)
	}
	if st.State != "partial" || st.V4.Problem != ProblemConflict {
		t.Fatalf("应判为 partial/conflict，实际 %s/%s", st.State, st.V4.Problem)
	}
	detail := detailText(st.V4.Detail)
	for _, want := range []string{"mark 0x10000000", "nat", "--to-ports 1080", "匹配"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("冲突细节应包含 %q: %s", want, detail)
		}
	}
	// The resources read back are still the lease's own, unchanged.
	if st.Mark != l.Mark || st.Table != l.Table || st.Pref != l.Pref {
		t.Fatalf("冲突不得改写租约资源: %+v", st)
	}
	// The read budget is not inflated: the same reads as the healthy pass.
	if r := m.Reads(); r != healthyReads {
		t.Fatalf("冲突核验不得增加读取: %d vs %d", r, healthyReads)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("冲突核验不得写入: %v", w)
	}

	// --- 2. Probe/Inspect: the preflight avoids the bit for a *new* commit
	//        (it prefers 0x20000000) and reports the lease's own bit as taken.
	f.calls = nil
	m.ResetCounters()
	probe, err := m.Probe(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if probe.State != "conflict" {
		t.Fatalf("预检必须报冲突，实际 %s: %v", probe.State, probe.Conflicts)
	}
	if probe.Mark != "0x20000000" {
		t.Fatalf("预检应为首选位避开 0x10000000: %s", probe.Mark)
	}
	joined := strings.Join(probe.Conflicts, " | ")
	if !strings.Contains(joined, "0x10000000") || !strings.Contains(joined, "--to-ports 1080") {
		t.Fatalf("预检冲突必须点名活动租约的位与外部对象: %s", joined)
	}
	if probe.Ready() {
		t.Fatal("冲突预检不得视为 ready")
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("预检不得写入: %v", w)
	}

	f.calls = nil
	m.ResetCounters()
	ins, err := m.Inspect(ctx())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if !ins.Trusted() || ins.ShapeKnown() {
		t.Fatalf("冲突观测可信但不携带形状: trusted=%t shape=%t", ins.Trusted(), ins.ShapeKnown())
	}
	if ins.Status == nil || ins.Status.Up() || ins.Status.V4.Exclusive {
		t.Fatalf("Inspect 的状态不得为 up: %+v", ins.Status)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("Inspect 不得写入: %v", w)
	}
	// A conflict aborts the preflight before the LAN discovery, so the read
	// budget never grows while the conflict lasts.
	if r := m.Reads(); r > healthyEventReads {
		t.Fatalf("冲突事件的读预算不得高于无差异事件: %d > %d", r, healthyEventReads)
	}

	// --- 3. Explicit Apply: refused before the first write. No migration to the
	//        preferred candidate, no overwrite and no teardown of the entries.
	f.calls = nil
	m.ResetCounters()
	err = m.Apply(ctx(), Scope{Kind: ScopeAll})
	ne, ok := err.(*Error)
	if !ok || ne.Kind != KindConflict {
		t.Fatalf("显式 Apply 必须报冲突，实际 %v", err)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("冲突期间 Apply 必须零写: %v", w)
	}
	if got := hookCount(f); got != hooks {
		t.Fatalf("冲突期间不得拆除入口: %d -> %d", hooks, got)
	}
	l2, err := LoadLease(leasePath)
	if err != nil || l2 == nil {
		t.Fatalf("冲突期间必须保留租约: %v", err)
	}
	if l2.Mark != l.Mark || l2.Table != l.Table || l2.Pref != l.Pref || l2.State != LeaseActive {
		t.Fatalf("冲突期间不得迁移租约资源: %+v", l2)
	}
	// The other module's rule is untouched and ours is still in place.
	if len(f.nat["OUTPUT"]) != 2 {
		t.Fatalf("冲突期间不得改动 nat 规则: %v", f.nat["OUTPUT"])
	}
	if !strings.Contains(strings.Join(f.nat["OUTPUT"][0], " "), markSpec(l.Mark)) {
		t.Fatalf("自有 nat 规则应保持原样: %v", f.nat["OUTPUT"][0])
	}
	if strings.Join(f.nat["OUTPUT"][1], " ") != strings.Join(foreignNatConnmark(l.Mark), " ") {
		t.Fatalf("不得改动其它模块的 nat 规则: %v", f.nat["OUTPUT"][1])
	}

	// --- 4. Explicit removal is still available (the stop entry point stays).
	if err := m.Remove(ctx()); err != nil {
		t.Fatalf("冲突期间停止接管必须仍然可用: %v", err)
	}
	if len(f.nat["OUTPUT"]) != 1 || strings.Join(f.nat["OUTPUT"][0], " ") != strings.Join(foreignNatConnmark(l.Mark), " ") {
		t.Fatalf("撤销只应删除自有对象: %v", f.nat["OUTPUT"])
	}
	if got := hookCount(f); got != 0 {
		t.Fatalf("撤销后入口应清空: %d", got)
	}
}

// Scenario: the same overlap is detected for a foreign mark in the mangle
// chains reachable from OUTPUT, for a foreign RPDB rule consuming our mark, and
// for a foreign rule that stoles our RPDB priority or points at our routing
// table. Every case reports a conflict without a single write.
func TestCoexistMarkPrefTableConflicts(t *testing.T) {
	cases := []struct {
		name string
		// inject adds the foreign object after a healthy commit.
		inject func(f *fakeSystem, l *Lease)
		// want are the substrings the conflict detail must name.
		want []string
	}{
		{"mangle-match", func(f *fakeSystem, l *Lease) {
			f.chains[4]["OTHER"] = [][]string{{"-m", "connmark", "--mark", markSpec(l.Mark), "-j", "ACCEPT"}}
			f.chains[4]["OUTPUT"] = append(f.chains[4]["OUTPUT"], []string{"-p", "udp", "-j", "OTHER"})
		}, []string{"mark " + "0x10000000", "mangle OTHER", "匹配"}},
		{"mangle-write", func(f *fakeSystem, l *Lease) {
			f.chains[4]["OTHER"] = [][]string{{"-j", "MARK", "--set-xmark", markSpec(l.Mark)}}
			f.chains[4]["OUTPUT"] = append(f.chains[4]["OUTPUT"], []string{"-p", "udp", "-j", "OTHER"})
		}, []string{"mark 0x10000000", "mangle OTHER", "写入"}},
		{"rpdb-mark", func(f *fakeSystem, l *Lease) {
			f.ipRules[4] = append(f.ipRules[4], fakeRule{Pref: 7000, Mark: parseMarkValue(l.Mark), Table: 7000})
		}, []string{"fwmark 0x10000000", "lookup 7000"}},
		{"rpdb-pref", func(f *fakeSystem, l *Lease) {
			f.ipRules[4] = append(f.ipRules[4], fakeRule{Pref: l.Pref, Mark: 0x80000000, Table: 7000})
		}, []string{"RPDB 优先级 " + strconv.Itoa(PrefMin), "lookup 7000"}},
		{"rpdb-table", func(f *fakeSystem, l *Lease) {
			f.ipRules[4] = append(f.ipRules[4], fakeRule{Pref: 7000, Mark: 0x80000000, Table: l.Table})
		}, []string{"路由表 " + strconv.Itoa(7100), "lookup 7100"}},
		{"nat-redirect-other-chain", func(f *fakeSystem, l *Lease) {
			f.nat["PREROUTING"] = append(f.nat["PREROUTING"],
				[]string{"-p", "tcp", "-j", "REDIRECT", "--to-ports", strconv.Itoa(RedirectPort)})
		}, []string{"nat PREROUTING", strconv.Itoa(RedirectPort)}},
		{"tproxy-port", func(f *fakeSystem, l *Lease) {
			f.chains[4]["OTHER"] = [][]string{{"-p", "udp", "-j", "TPROXY", "--on-port", strconv.Itoa(TProxyPort)}}
			f.chains[4]["OUTPUT"] = append(f.chains[4]["OUTPUT"], []string{"-p", "udp", "-j", "OTHER"})
		}, []string{strconv.Itoa(TProxyPort), "OTHER"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			m, leasePath := newHybridManager(t, f)
			if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			l, _ := LoadLease(leasePath)
			// The foreign object is added after the takeover is healthy.
			tc.inject(f, l)
			hooks := hookCount(f)

			f.calls = nil
			m.ResetCounters()
			st, err := m.Status(ctx())
			if err != nil {
				t.Fatal(err)
			}
			if st.Up() || st.V4.OK() || st.V4.Exclusive {
				t.Fatalf("必须报冲突而不是 up: %s %+v", st.State, st.V4)
			}
			if st.V4.Problem != ProblemConflict {
				t.Fatalf("问题类型应为 conflict，实际 %s: %v", st.V4.Problem, st.V4.Detail)
			}
			detail := detailText(st.V4.Detail)
			for _, want := range tc.want {
				if !strings.Contains(detail, want) {
					t.Fatalf("冲突细节应包含 %q: %s", want, detail)
				}
			}

			probe, err := m.Probe(ctx())
			if err != nil {
				t.Fatal(err)
			}
			if probe.State != "conflict" {
				t.Fatalf("预检必须报冲突，实际 %s: %v", probe.State, probe.Conflicts)
			}
			if len(probe.Conflicts) == 0 {
				t.Fatal("预检冲突必须列出对象")
			}

			f.calls = nil
			m.ResetCounters()
			if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
				t.Fatal("冲突期间 Apply 不得成功")
			} else if ne, ok := err.(*Error); !ok || ne.Kind != KindConflict {
				t.Fatalf("应为 conflict，实际 %v", err)
			}
			if w := f.writeCommands(); len(w) != 0 {
				t.Fatalf("冲突期间必须零写: %v", w)
			}
			if got := hookCount(f); got != hooks {
				t.Fatalf("冲突期间不得拆除入口: %d -> %d", hooks, got)
			}
			if l2, _ := LoadLease(leasePath); l2 == nil || l2.Mark != l.Mark || l2.Table != l.Table || l2.Pref != l.Pref {
				t.Fatalf("冲突期间不得改写租约: %v", l2)
			}
		})
	}
}

// Scenario: only the preferred candidate changed. At commit time 0x10000000 was
// occupied, so the lease uses 0x20000000; the other module then releases the
// bit. The preflight now prefers 0x10000000 again, but the lease's own bit is
// untouched: that is not a conflict, the takeover stays up and nothing is
// rewritten. A different preferred candidate must never be mistaken for a
// conflict, and an occupied candidate elsewhere must never be one either.
func TestCoexistPreferredCandidateDriftIsNotConflict(t *testing.T) {
	f := newFake()
	// At commit time the preferred bit is taken by another module.
	foreign := foreignNatConnmark("0x10000000")
	f.nat["OUTPUT"] = append(f.nat["OUTPUT"], foreign)
	m, leasePath := newHybridManager(t, f)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, _ := LoadLease(leasePath)
	if l == nil || l.Mark != "0x20000000" {
		t.Fatalf("前置条件失败：应选择次选位 0x20000000: %v", l)
	}
	st, err := m.Status(ctx())
	if err != nil || !st.Up() {
		t.Fatalf("并存但无重叠时应为 up: %v %+v %v", err, st, st.Detail)
	}

	// The other module releases the bit: the preferred candidate changes, the
	// lease does not.
	f.nat["OUTPUT"] = f.nat["OUTPUT"][:1] // keep only our own rule
	if len(f.nat["OUTPUT"]) != 1 {
		t.Fatalf("前置条件失败: %v", f.nat["OUTPUT"])
	}
	f.calls = nil
	m.ResetCounters()
	probe, err := m.Probe(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if probe.Mark != "0x10000000" {
		t.Fatalf("首选位应重新变为 0x10000000: %+v", probe)
	}
	if probe.State != "ready" {
		t.Fatalf("仅首选位变化不是冲突: %s %v", probe.State, probe.Conflicts)
	}
	ins, err := m.Inspect(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if ins.Status == nil || !ins.Status.Up() || !ins.Status.V4.Exclusive {
		t.Fatalf("仅首选位变化不得判为降级: %+v", ins.Status)
	}
	if ins.Probe == nil || ins.Probe.Mark == ins.Lease.Mark {
		t.Fatalf("前置条件失败：首选位与租约位应不同: %+v", ins.Probe)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("仅首选位变化不得写入: %v", w)
	}
	if l2, _ := LoadLease(leasePath); l2.Mark != l.Mark {
		t.Fatalf("仅首选位变化不得改写租约: %s -> %s", l.Mark, l2.Mark)
	}
}

// Scenario: the conflict is resolved. Once the other module removes its rule,
// the very next verification reports up again without a single write, so the
// degraded state is not sticky and no migration is needed.
func TestCoexistConflictClearsWhenOtherModuleLeaves(t *testing.T) {
	f := newFake()
	m, leasePath := newHybridManager(t, f)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, _ := LoadLease(leasePath)
	hooks := hookCount(f)

	f.nat["OUTPUT"] = append(f.nat["OUTPUT"], foreignNatConnmark(l.Mark))
	if st, err := m.Status(ctx()); err != nil || st.Up() || st.V4.Problem != ProblemConflict {
		t.Fatalf("前置条件失败：应检出冲突: %v %+v", err, st)
	}

	// The other module leaves.
	f.nat["OUTPUT"] = f.nat["OUTPUT"][:1]
	f.calls = nil
	m.ResetCounters()
	st, err := m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Up() || !st.V4.OK() || !st.V4.Exclusive || len(st.Detail) != 0 {
		t.Fatalf("冲突解除后应恢复 up: %s %+v %v", st.State, st.V4, st.Detail)
	}
	ins, err := m.Inspect(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !ins.Trusted() || !ins.ShapeKnown() || ins.Status == nil || !ins.Status.Up() {
		t.Fatalf("冲突解除后事件观测应为健康且形状已知: %+v %+v", ins.Probe, ins.Status)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("冲突解除不得写入: %v", w)
	}
	if got := hookCount(f); got != hooks {
		t.Fatalf("入口必须保持: %d -> %d", hooks, got)
	}
	if l2, _ := LoadLease(leasePath); l2 == nil || l2.Mark != l.Mark || l2.State != LeaseActive {
		t.Fatalf("租约必须保持不变: %v", l2)
	}
}

// Scenario: the classic (TPROXY) layout is held to the same rule. A foreign
// chain writing our packet mark bit is a conflict, while a foreign rule using a
// different candidate bit is not one at all.
func TestCoexistClassicMarkWrite(t *testing.T) {
	f := newFake()
	m, leasePath := newTestManager(t, f, true)
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	l, _ := LoadLease(leasePath)
	if l == nil || l.Mark != "0x10000000" {
		t.Fatalf("前置条件失败: %v", l)
	}
	// A rule on a different candidate bit is no overlap of the lease's bit.
	f.chains[4]["OTHER"] = [][]string{{"-m", "mark", "--mark", "0x40000000/0x40000000", "-j", "ACCEPT"}}
	f.chains[4]["OUTPUT"] = append(f.chains[4]["OUTPUT"], []string{"-p", "udp", "-j", "OTHER"})
	f.calls = nil
	m.ResetCounters()
	if probe, err := m.Probe(ctx()); err != nil || probe.State != "ready" {
		t.Fatalf("其它候选位被占用不是冲突: %v %+v", err, probe)
	}
	st, err := m.Status(ctx())
	if err != nil || !st.Up() || !st.V4.Exclusive {
		t.Fatalf("共用其它位不得影响本租约: %v %+v %v", err, st, st.Detail)
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("不得写入: %v", w)
	}

	// A foreign write of our own bit is a conflict.
	f.chains[4]["OTHER"] = [][]string{{"-j", "MARK", "--set-xmark", markSpec(l.Mark)}}
	f.calls = nil
	m.ResetCounters()
	st, err = m.Status(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if st.Up() || st.V4.Problem != ProblemConflict || st.V4.Exclusive {
		t.Fatalf("共用本租约的 mark 位必须报冲突: %s %+v", st.State, st.V4)
	}
	if !strings.Contains(detailText(st.V4.Detail), "mangle OTHER") {
		t.Fatalf("冲突细节应点名外部链: %s", detailText(st.V4.Detail))
	}
	if probe, err := m.Probe(ctx()); err != nil || probe.State != "conflict" {
		t.Fatalf("预检必须报冲突: %v %+v", err, probe)
	}
	f.calls = nil
	m.ResetCounters()
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
		t.Fatal("冲突期间 Apply 不得成功")
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("冲突期间必须零写: %v", w)
	}
}
