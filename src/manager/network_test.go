package main

import (
	"context"
	"testing"
	"time"

	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/events"
	"nakedsb.local/manager/internal/netrules"
)

// unknownProbePlane models the RC2 hazard: the preflight returns a non-nil
// result, a nil Go error, State=unknown and an empty LAN list.
type unknownProbePlane struct {
	*fakeDataPlane
	probe *netrules.ProbeResult
}

func (u *unknownProbePlane) Probe(context.Context) (*netrules.ProbeResult, error) {
	p := *u.probe
	return &p, nil
}

// leasePlane exposes a lease and an inspection to the event path, so the LAN
// incremental decision can be exercised without a real iptables.
type leasePlane struct {
	*fakeDataPlane
	ins        *netrules.Inspection
	inspected  int
	inspectedS []netrules.Scope
}

func (l *leasePlane) Inspect(context.Context) (*netrules.Inspection, error) {
	l.inspected++
	return l.ins, nil
}

func (l *leasePlane) ApplyInspected(_ context.Context, scope netrules.Scope, ins *netrules.Inspection) error {
	l.inspectedS = append(l.inspectedS, scope)
	// The incremental commit records the new subnets in the lease, exactly like
	// netrules does after a verified rewrite.
	if l.ins != nil && l.ins.Lease != nil {
		l.ins.Lease.LAN4, l.ins.Lease.LAN6 = l.ins.Probe.LAN4, l.ins.Probe.LAN6
	}
	return nil
}

// strictPlane adds the listener ownership read-back and writes a real active
// lease, so the commit verification can be exercised end to end.
type strictPlane struct {
	*fakeDataPlane
	leasePath string
	owned     bool
}

func (s *strictPlane) Apply(ctx context.Context, scope netrules.Scope) error {
	if err := s.fakeDataPlane.Apply(ctx, scope); err != nil {
		return err
	}
	l := &netrules.Lease{Version: netrules.LeaseVersion, State: netrules.LeaseActive,
		Mark: "0x10000000", Table: 7100, Pref: netrules.PrefMin, Port: netrules.TProxyPort,
		V4: true, V6: true, Scope: scope, LAN4: []string{"192.168.1.0/24"}}
	l.Own("4OUT")
	return l.Save(s.leasePath)
}

func (s *strictPlane) OwnedReady(v4, v6 bool) bool { return s.owned }

// The very first netlink event has no fingerprint baseline yet: it must trigger
// one verification/re-apply instead of being treated as "no change".
func TestFirstNetlinkEventReapplies(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	dp.setStatus("partial", "all")
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.st.Network.State = "partial"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	if d.fpKnown || d.fingerprint != "" {
		t.Fatal("前置条件失败：尚无指纹基线")
	}

	d.onNetlink(events.Event{Kinds: []string{"link"}})
	if dp.applyCount() != 1 {
		t.Fatalf("首次 netlink 事件必须触发一次核对/重应用: %d", dp.applyCount())
	}
	if !d.fpKnown {
		t.Error("首次事件应建立指纹基线")
	}

	// The same event with a healthy takeover writes nothing.
	dp.setStatus("up", "all")
	d.onNetlink(events.Event{Kinds: []string{"link"}})
	if dp.applyCount() != 1 {
		t.Errorf("无差异的事件不得重应用: %d", dp.applyCount())
	}

	// A real shape change re-applies inside Apply's own preflight: the event
	// path never tears the entry down first, so a failed preflight cannot leave
	// the device without rules.
	dp.setLAN4([]string{"10.0.0.0/8"})
	dp.setStatus("partial", "all")
	beforeRemove := dp.removeCount()
	d.onNetlink(events.Event{Kinds: []string{"addr4"}})
	if dp.removeCount() != beforeRemove {
		t.Errorf("形状变化不得先撤流（预检失败会留下无规则窗口）: %d -> %d", beforeRemove, dp.removeCount())
	}
	if dp.applyCount() != 2 {
		t.Errorf("链路形状变化后应恢复接管: %d", dp.applyCount())
	}
}

// A lost netlink subscription is mirrored into monitors.netlink (up/limited/
// failed), a rebuild triggers an immediate verification, and nothing turns into
// a polling loop.
func TestNetlinkReadErrorTriggersRebuild(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	nl := newFakeNetlink()
	d.nl = nl
	d.nlCh = nl.Events()
	d.st.Monitors.Netlink = events.StateUp
	d.persist()

	// 1) read failure: the watcher reports failed and asks for a rebuild.
	nl.setStatus(events.WatcherStatus{State: events.StateFailed, Err: "read: bad file descriptor", Rebuild: true, Verify: true, Attempts: 1})
	nl.ch <- events.Event{Kinds: []string{"link"}, Overflow: true, State: events.StateFailed, Err: "read: bad file descriptor"}
	d.onNetlink(<-nl.ch)
	if d.st.Monitors.Netlink != events.StateFailed {
		t.Errorf("monitors.netlink 必须显示真实状态 failed: %s", d.st.Monitors.Netlink)
	}
	if st := readState(t, p); st.Monitors.Netlink != events.StateFailed {
		t.Errorf("持久化状态必须反映 failed: %s", st.Monitors.Netlink)
	}

	// 2) rebuild in progress with missed messages: limited, no polling timer.
	nl.setStatus(events.WatcherStatus{State: events.StateLimited, Rebuild: true, Verify: true, Overflows: 2, Attempts: 2})
	nl.ch <- events.Event{Kinds: []string{"route"}, Overflow: true, State: events.StateLimited}
	d.onNetlink(<-nl.ch)
	if d.st.Monitors.Netlink != events.StateLimited {
		t.Errorf("monitors.netlink 应显示 limited: %s", d.st.Monitors.Netlink)
	}
	if dl := d.nextDeadline(); !dl.IsZero() {
		t.Errorf("netlink 故障不得转轮询: %v", dl)
	}

	// 3) rebuild succeeded: the watcher asks for an immediate verification.
	dp.setStatus("partial", "all")
	nl.setStatus(events.WatcherStatus{State: events.StateUp, Verify: true})
	nl.ch <- events.Event{Overflow: true, State: events.StateUp}
	before := dp.applyCount()
	d.onNetlink(<-nl.ch)
	if d.st.Monitors.Netlink != events.StateUp {
		t.Errorf("重建成功后应回到 up: %s", d.st.Monitors.Netlink)
	}
	if nl.verifyCount() == 0 {
		t.Error("核对完成后必须 MarkVerified")
	}
	if dp.applyCount() != before+1 {
		t.Errorf("重建成功后必须立即核对并恢复接管: %d -> %d", before, dp.applyCount())
	}
}

// An unknown preflight answer is never a reason to touch the network: the
// installed rules, the last trusted fingerprint baseline, the lease and
// last_verified stay exactly as they are, the watcher keeps its missed-message
// flag, and only a bounded re-query is scheduled.
func TestUnknownProbeKeepsBaselineAndLease(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	nl := newFakeNetlink()
	nl.setStatus(events.WatcherStatus{State: events.StateLimited, Verify: true, Overflows: 1})
	d.nl = nl
	d.nlCh = nl.Events()

	// Establish the trusted baseline first (zero writes, one verification).
	d.onNetlink(events.Event{Kinds: []string{"link"}})
	if !d.fpKnown || d.fingerprint == "" {
		t.Fatal("前置条件失败：需要一条可信基线")
	}
	if dp.applyCount() != 0 || dp.removeCount() != 0 {
		t.Fatalf("无差异事件不得写入: apply=%d remove=%d", dp.applyCount(), dp.removeCount())
	}
	baseline := d.fingerprint
	d.st.LastVerified = 12345
	d.st.Network.State = "up"
	d.persist()
	// The watcher again asks for a verification after missed messages.
	nl.verified = 0
	nl.setStatus(events.WatcherStatus{State: events.StateLimited, Verify: true, Overflows: 2})

	// The preflight now answers: non-nil result, nil error, State=unknown, no LAN.
	unknown := &unknownProbePlane{fakeDataPlane: dp,
		probe: &netrules.ProbeResult{State: "unknown", Unknown: []string{"ip -4 rule show 失败: 退出码 1"}}}
	d.nr = unknown
	d.onNetlink(events.Event{Kinds: []string{"addr4"}})

	if dp.applyCount() != 0 || dp.removeCount() != 0 {
		t.Errorf("未知结果不得写入任何规则: apply=%d remove=%d", dp.applyCount(), dp.removeCount())
	}
	if d.fingerprint != baseline {
		t.Errorf("未知结果不得改写指纹基线: %q -> %q", baseline, d.fingerprint)
	}
	if d.st.LastVerified != 12345 {
		t.Errorf("未知结果不得刷新 last_verified: %d", d.st.LastVerified)
	}
	if nl.verifyCount() != 0 {
		t.Error("未知结果不得清除丢事件标记（MarkVerified）")
	}
	if d.st.Network.State != "unknown" {
		t.Errorf("应记录降级状态 unknown: %s", d.st.Network.State)
	}
	if d.netDue.IsZero() || d.st.Retry.Network.NextAt != d.netDue.Unix() {
		t.Errorf("必须排期有界重查且高精度与持久化截止时间一致: due=%v next_at=%d", d.netDue, d.st.Retry.Network.NextAt)
	}
	if d.st.Retry.Network.Attempts != 1 {
		t.Errorf("首次降级应消耗第 1 次重查预算: %+v", d.st.Retry.Network)
	}
	if dl := d.nextDeadline(); !dl.Equal(d.netDue) {
		t.Errorf("定时器应使用高精度截止时间: %v vs %v", dl, d.netDue)
	}
	// An event storm reuses the pending deadline instead of spending the budget.
	for i := 0; i < 4; i++ {
		d.onNetlink(events.Event{Kinds: []string{"route"}})
	}
	if d.st.Retry.Network.Attempts != 1 || d.netDue.Unix() != d.st.Retry.Network.NextAt {
		t.Errorf("降级期间的事件不得叠加消耗预算: %+v due=%v", d.st.Retry.Network, d.netDue)
	}
	// The scheduled re-query is bounded by the contract backoff (2/5/15s).
	if got := time.Until(d.netDue); got > 2*time.Second || got < 500*time.Millisecond {
		t.Errorf("首次重查应落在 2s 退避内: %v", got)
	}

	// Once the queries recover, one event verifies again: last_verified is
	// refreshed, the missed-message flag is cleared and the budget is reopened.
	d.nr = dp
	dp.setStatus("up", "all")
	d.onNetlink(events.Event{Kinds: []string{"addr4"}, State: events.StateUp})
	if d.st.Network.State != "up" {
		t.Errorf("恢复后状态应为 up: %s", d.st.Network.State)
	}
	if d.st.LastVerified == 12345 {
		t.Error("核对成功后必须刷新 last_verified")
	}
	if nl.verifyCount() == 0 {
		t.Error("核对成功后必须清除丢事件标记")
	}
	if !d.netDue.IsZero() || d.st.Retry.Network.NextAt != 0 || d.st.Retry.Network.Attempts != 0 {
		t.Errorf("核对成功后应清空网络重试排期: %+v due=%v", d.st.Retry.Network, d.netDue)
	}
}

// Health verification that came back unknown (queries failed inside Status)
// must degrade exactly like an unknown preflight: keep the rules, do not
// withdraw, do not refresh last_verified.
func TestUnknownStatusKeepsTakeover(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	d.fpKnown = true
	d.fingerprint = d.netFingerprint(netObservation{probe: &netrules.ProbeResult{State: "ready", LAN4: []string{"192.168.1.0/24"}}})
	d.st.LastVerified = 42
	dp.setStatusDetail("unknown", "all", netrules.ProblemUnknown, []string{"IPv4 RPDB 读取失败"})

	d.onNetlink(events.Event{Kinds: []string{"addr4"}})
	if dp.removeCount() != 0 || dp.applyCount() != 0 {
		t.Errorf("状态未知不得改撤或重写: apply=%d remove=%d", dp.applyCount(), dp.removeCount())
	}
	if d.st.LastVerified != 42 {
		t.Errorf("状态未知不得刷新 last_verified: %d", d.st.LastVerified)
	}
	if d.st.Network.State != "unknown" {
		t.Errorf("应记录 unknown: %s", d.st.Network.State)
	}
	if d.netDue.IsZero() {
		t.Error("状态未知必须排期有界重查")
	}
}

// Scope off only withdraws on a verified picture; an unknown answer leaves the
// rules alone instead of deleting objects on unreadable evidence.
func TestScopeOffUnknownDoesNotRemove(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "off"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	dp.setStatusDetail("unknown", "all", netrules.ProblemUnknown, []string{"ip -4 rule show 失败"})
	d.onNetlink(events.Event{Kinds: []string{"addr4"}})
	if dp.removeCount() != 0 {
		t.Errorf("未知结果不得撤销接管: %d", dp.removeCount())
	}
	if d.st.Network.State != "unknown" {
		t.Errorf("应记录 unknown: %s", d.st.Network.State)
	}
	// With a verified picture (rules still installed) the withdrawal proceeds.
	dp.setStatus("up", "all")
	d.onNetlink(events.Event{Kinds: []string{"addr4"}})
	if dp.removeCount() != 1 {
		t.Errorf("核对到残留时必须撤销一次: %d", dp.removeCount())
	}
	if d.st.Network.State != "down" {
		t.Errorf("撤销成功后状态应为 down: %s", d.st.Network.State)
	}
}

// The LAN-only path is taken when the active lease records different directly
// connected subnets than the trusted observation: the event never pre-withdraws
// and the commit goes through the inspection the event already made.
func TestLANChangeUsesIncrementalPath(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	base := newFakeDataPlane()
	lease := &netrules.Lease{Version: netrules.LeaseVersion, State: netrules.LeaseActive,
		Mark: "0x10000000", Table: 7100, Pref: netrules.PrefMin, Port: netrules.TProxyPort,
		V4: true, V6: true, Scope: netrules.Scope{Kind: netrules.ScopeAll},
		LAN4: []string{"192.168.1.0/24"}, LAN6: []string{"fd00:1::/64"}}
	lease.Own("4OUT")
	probe := &netrules.ProbeResult{State: "ready", V4: true, V6: true, Mark: lease.Mark, Table: lease.Table,
		Pref: lease.Pref, LAN4: []string{"192.168.1.0/24"}, LAN6: lease.LAN6, Listeners: true}
	ins := &netrules.Inspection{Probe: probe, Lease: lease, Status: statusOf("up", "all")}
	dp := &leasePlane{fakeDataPlane: base, ins: ins}
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	// Establish the baseline with the old subnet first.
	d.onNetlink(events.Event{Kinds: []string{"link"}})
	if dp.inspected != 1 || len(dp.inspectedS) != 0 || base.applyCount() != 0 {
		t.Fatalf("无变化事件不得提交: inspect=%d commit=%d apply=%d", dp.inspected, len(dp.inspectedS), base.applyCount())
	}
	// Now the connected subnet changed: only the LAN block is rewritten.
	ins.Probe.LAN4 = []string{"192.168.2.0/24"}
	d.onNetlink(events.Event{Kinds: []string{"addr4"}})
	if len(dp.inspectedS) != 1 {
		t.Fatalf("换网段必须走一次增量提交: %v", dp.inspectedS)
	}
	if base.applyCount() != 0 || base.removeCount() != 0 {
		t.Errorf("增量路径不得整表重建或先撤流: apply=%d remove=%d", base.applyCount(), base.removeCount())
	}
	if len(lease.LAN4) != 1 || lease.LAN4[0] != "192.168.2.0/24" {
		t.Errorf("租约应记录新网段: %v", lease.LAN4)
	}
	if d.st.Network.State != "up" {
		t.Errorf("增量更新后状态应为 up: %s", d.st.Network.State)
	}
	// A second event with the same shape is a no-op again.
	d.onNetlink(events.Event{Kinds: []string{"addr4"}})
	if len(dp.inspectedS) != 1 {
		t.Errorf("同一形状不得重复提交: %d", len(dp.inspectedS))
	}
}

// A commit is only reported as up after the read-back passed: an active lease
// on disk and listener ownership proven for this exact core process.
func TestCommitReadBackRequired(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := &strictPlane{fakeDataPlane: newFakeDataPlane(), leasePath: p.Lease, owned: false}
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Mode = "tproxy" // strictPlane creates a classic lease
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	if err := d.applyNetwork(true); err == nil {
		t.Fatal("监听归属核验失败时不得报告成功")
	}
	if d.st.Network.State == "up" {
		t.Errorf("归属未证明时状态不得为 up: %s", d.st.Network.State)
	}
	if d.st.LastVerified != 0 {
		t.Errorf("失败的核验不得刷新 last_verified: %d", d.st.LastVerified)
	}
	if d.netDue.IsZero() || d.st.Retry.Network.Attempts != 1 {
		t.Errorf("失败应安排有界重试: %+v due=%v", d.st.Retry.Network, d.netDue)
	}
	// Once ownership is proven the same commit succeeds and clears the retry.
	dp.owned = true
	if err := d.applyNetwork(false); err != nil {
		t.Fatalf("归属证明后应成功: %v", err)
	}
	if d.st.Network.State != "up" || d.st.LastVerified == 0 {
		t.Errorf("成功应记录 up 与 last_verified: %s %d", d.st.Network.State, d.st.LastVerified)
	}
	if !d.netDue.IsZero() || d.st.Retry.Network.NextAt != 0 {
		t.Errorf("成功后应清空排期: %+v due=%v", d.st.Retry.Network, d.netDue)
	}
}

// With an exhausted takeover budget no ordinary event may re-apply the rules;
// only sb recover or a confirmed network change reopens the budget.
func TestNoReapplyAfterBudgetExhausted(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	dp.setStatus("partial", "all")
	dp.setApplyErr(&netrules.Error{Stage: "apply", Kind: netrules.KindUnknown, Cause: "预检读取失败", Retryable: true})
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}

	// One initial attempt plus the three scheduled retries spend the budget.
	if err := d.applyNetwork(false); err == nil {
		t.Fatal("第一次接管应失败")
	}
	for i := 0; i < len(netBackoff); i++ {
		fireNetRetry(t, d)
	}
	if dp.applyCount() != len(netBackoff)+1 {
		t.Fatalf("接管尝试次数应为 %d: %d", len(netBackoff)+1, dp.applyCount())
	}
	if !d.netBudgetSpent() {
		t.Fatalf("接管预算应用尽: %+v", d.st.Retry.Network)
	}
	spent := dp.applyCount()

	// Ordinary events (even repeated ones) never re-apply.
	for i := 0; i < 3; i++ {
		d.onNetlink(events.Event{Kinds: []string{"route"}})
	}
	if dp.applyCount() != spent {
		t.Errorf("预算用尽后普通事件不得重应用: %d -> %d", spent, dp.applyCount())
	}
	if d.st.Retry.Network.NextAt != 0 || !d.netDue.IsZero() {
		t.Errorf("预算用尽后不得再安排重试: next_at=%d due=%v", d.st.Retry.Network.NextAt, d.netDue)
	}

	// sb recover reopens the budget.
	resp := d.recoverTakeover()
	if resp.OK {
		t.Fatal("接管仍然失败时 recover 不得报告成功")
	}
	if dp.applyCount() != spent+1 {
		t.Errorf("recover 必须重新开放预算并尝试一次: %d -> %d", spent, dp.applyCount())
	}

	// Exhaust it again, then a confirmed network change reopens it once.
	for i := 0; i < len(netBackoff)-1; i++ {
		fireNetRetry(t, d)
	}
	if dp.applyCount() != spent+len(netBackoff) {
		t.Fatalf("第二次应用尽时尝试次数不符: %d", dp.applyCount())
	}
	exhausted := dp.applyCount()
	d.onNetlink(events.Event{Kinds: []string{"link"}}) // establishes the baseline
	if dp.applyCount() != exhausted {
		t.Errorf("建立基线的事件不得重应用: %d -> %d", exhausted, dp.applyCount())
	}
	dp.setLAN4([]string{"172.16.0.0/12"})
	d.onNetlink(events.Event{Kinds: []string{"addr4"}})
	if dp.applyCount() != exhausted+1 {
		t.Errorf("确认的链路变化应重新开放预算并应用一次: %d -> %d", exhausted, dp.applyCount())
	}
}

// A netlink watcher that gives up is replaced by a single user-triggered attempt
// (sb recover), never by a periodic retry.
func TestRecoverRebuildsDeadNetlink(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	dead := newFakeNetlink()
	dead.setStatus(events.WatcherStatus{State: events.StateFailed, Err: "socket closed", Attempts: events.MaxRebuildAttempts})
	d.nl = dead
	d.nlCh = dead.Events()
	d.st.Monitors.Netlink = events.StateFailed
	fresh := newFakeNetlink()
	built := 0
	d.newNetlink = func() (netlinkWatcher, error) {
		built++
		return fresh, nil
	}
	if resp := d.recoverTakeover(); !resp.OK {
		t.Fatalf("recover 应成功: %+v", resp.Error)
	}
	if built != 1 {
		t.Errorf("recover 应只重建一次 netlink 订阅: %d", built)
	}
	if !dead.closed {
		t.Error("失效的订阅应被关闭")
	}
	if d.st.Monitors.Netlink != events.StateUp {
		t.Errorf("重建后 monitors.netlink 应为 up: %s", d.st.Monitors.Netlink)
	}
	if d.nl != fresh {
		t.Error("应接入新的订阅")
	}
	// A healthy subscription is never rebuilt.
	if err := d.restartNetlink(); err != nil {
		t.Fatalf("restartNetlink: %v", err)
	}
	if built != 1 {
		t.Errorf("健康订阅不得重建: %d", built)
	}
}

// An event that arrives while the data plane is unchanged must not write rules
// and must refresh last_verified.
func TestNetlinkEventRefreshesVerification(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	d := newTestDaemonWith(t, p, true, dp)
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}
	d.fpKnown = true
	d.fingerprint = d.netFingerprint(netObservation{probe: &netrules.ProbeResult{State: "ready", LAN4: []string{"192.168.1.0/24"}}})
	d.st.LastVerified = 0
	d.onNetlink(events.Event{Kinds: []string{"link"}})
	if dp.applyCount() != 0 {
		t.Errorf("无差异事件不得写规则: %d", dp.applyCount())
	}
	if d.st.LastVerified == 0 {
		t.Error("核对后必须刷新 last_verified")
	}
	if dl := d.nextDeadline(); !dl.IsZero() {
		t.Errorf("稳定态不得留下定时器: %v", dl)
	}
}

// A failed teardown must not be reported as down, and an unknown failure keeps
// the state unknown rather than pretending the network is clean.
func TestRemoveFailureKeepsEvidence(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	dp := newFakeDataPlane()
	dp.setRemoveErr(&netrules.Error{Stage: "remove", Kind: netrules.KindUnknown, Cause: "找不到 iptables，无法证明已清理", Retryable: true})
	d := newTestDaemonWith(t, p, false, dp)
	d.st.Network.State = "up"
	d.st.LastVerified = 7
	if err := d.removeNetwork(); err == nil {
		t.Fatal("无法证明已清理时不得报告成功")
	}
	if d.st.Network.State != "unknown" {
		t.Errorf("未知失败应记录 unknown: %s", d.st.Network.State)
	}
	if d.st.LastVerified != 7 {
		t.Errorf("失败不得刷新 last_verified: %d", d.st.LastVerified)
	}
	dp.setRemoveErr(&netrules.Error{Stage: "remove", Kind: netrules.KindVerify, Cause: "自有链仍被引用", Retryable: false})
	if err := d.removeNetwork(); err == nil {
		t.Fatal("撤销失败必须报错")
	}
	if d.st.Network.State != "partial" {
		t.Errorf("撤销失败应记录 partial: %s", d.st.Network.State)
	}
	dp.setRemoveErr(nil)
	if err := d.removeNetwork(); err != nil {
		t.Fatalf("撤销成功: %v", err)
	}
	if d.st.Network.State != "down" || d.st.LastVerified == 7 {
		t.Errorf("撤销完成应记录 down 与新的 last_verified: %s %d", d.st.Network.State, d.st.LastVerified)
	}
}
