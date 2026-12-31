package main

import (
	"context"
	"strings"
	"testing"

	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/events"
	"nakedsb.local/manager/internal/netrules"
)

// coexistPlane models the data plane with the lease visibility of the real
// *netrules.Manager: one inspection per event, a conflict that appears and
// disappears again, and a preferred candidate that drifts away from the lease.
type coexistPlane struct {
	*fakeDataPlane
	ins       *netrules.Inspection
	commits   int
	applyCall int
}

func (c *coexistPlane) Inspect(context.Context) (*netrules.Inspection, error) { return c.ins, nil }

func (c *coexistPlane) ApplyInspected(_ context.Context, _ netrules.Scope, _ *netrules.Inspection) error {
	c.commits++
	return nil
}

// Apply must never be reached while the preflight reports a conflict.
func (c *coexistPlane) Apply(ctx context.Context, scope netrules.Scope) error {
	c.applyCall++
	return c.fakeDataPlane.Apply(ctx, scope)
}

// coexistLease is the active lease of the scenario: hybrid, mark 0x10000000.
func coexistLease() *netrules.Lease {
	l := &netrules.Lease{Version: netrules.LeaseVersion, Model: netrules.LeaseModel, State: netrules.LeaseActive,
		Mark: "0x10000000", Table: 7100, Pref: netrules.PrefMin, Port: netrules.TProxyPort,
		V4: true, V6: true, Scope: netrules.Scope{Kind: netrules.ScopeAll},
		LAN4: []string{"192.168.1.0/24"}, LAN6: []string{"fd00:1::/64"}, Hybrid: true}
	l.Own("4OUT")
	l.Own("4NAT")
	return l
}

// coexistForeign is the competing object: another module's nat rule matching
// the connmark bit the lease uses.
const coexistForeign = `-A OUTPUT -p tcp -m connmark --mark 0x10000000/0x10000000 -j REDIRECT --to-ports 1080`

// conflictDetail is the operator-facing line of the conflict.
const conflictDetail = "iptables 活动租约使用的 mark 0x10000000 被外部规则匹配（iptables nat OUTPUT）: " + coexistForeign

// conflictInspection is the observation of an event while another module uses
// the very connmark bit the lease relies on: the preflight already prefers the
// next candidate for a new commit, and both preflight and verification name the
// competing object.
func conflictInspection(l *netrules.Lease) *netrules.Inspection {
	probe := &netrules.ProbeResult{
		State:     "conflict",
		V4:        true,
		V6:        true,
		Mark:      "0x20000000",
		Table:     l.Table,
		Pref:      l.Pref,
		Hybrid:    true,
		Conflicts: []string{conflictDetail},
	}
	st := &netrules.Status{State: "partial", Lease: "active", Scope: "all",
		Mark: l.Mark, Table: l.Table, Pref: l.Pref, Problem: netrules.ProblemConflict,
		Detail: []string{conflictDetail},
		V4: netrules.FamilyStatus{Family: 4, Problem: netrules.ProblemConflict, Exclusive: false,
			Detail: []string{conflictDetail}}}
	st.V6 = netrules.FamilyStatus{Family: 6, Exclusive: true}
	return &netrules.Inspection{Probe: probe, Lease: l, Status: st}
}

// healthyInspection is the same observation once the other module is gone — or
// while the preflight merely prefers another candidate bit than the lease uses.
func healthyInspection(l *netrules.Lease, preferred string) *netrules.Inspection {
	probe := &netrules.ProbeResult{State: "ready", V4: true, V6: true, Mark: preferred, Table: l.Table,
		Pref: l.Pref, Hybrid: true, LAN4: l.LAN4, LAN6: l.LAN6, Listeners: true, NatReady: true}
	st := statusOf("up", "all")
	st.Mark, st.Table, st.Pref = l.Mark, l.Table, l.Pref
	st.V4.Exclusive, st.V6.Exclusive = true, true
	return &netrules.Inspection{Probe: probe, Lease: l, Status: st}
}

// Scenario (review item 5, daemon side): hybrid is up, then another module adds
// a nat rule that uses the active connmark. The event path must not report up
// or healthy, must not migrate to the preferred candidate, must not overwrite or
// withdraw anything (zero writes, no commit, no removal), must keep the entries
// and must recover to healthy by itself once the resource is free again — all
// inside the unchanged 2/5/15s budget.
func TestExtraCoexistenceEventReportsConflictWithoutWrites(t *testing.T) {
	fastTimers(t)
	p := testPaths(t)
	writeTestConfig(t, p)
	base := newFakeDataPlane()
	lease := coexistLease()
	plane := &coexistPlane{fakeDataPlane: base, ins: healthyInspection(lease, lease.Mark)}
	d := newTestDaemonWith(t, p, true, plane)
	d.st.Desired.Mode = "hybrid"
	d.st.Desired.Running = true
	d.st.Desired.Scope = "all"
	d.persist()
	if err := d.startCore(core.ReasonUserStop); err != nil {
		t.Fatalf("startCore: %v", err)
	}

	// The healthy baseline: one event verifies, writes nothing, health ok.
	d.onNetlink(events.Event{Kinds: []string{"link"}})
	if plane.commits != 0 || plane.applyCall != 0 || base.removeCount() != 0 {
		t.Fatalf("无差异事件不得提交: commits=%d apply=%d remove=%d", plane.commits, plane.applyCall, base.removeCount())
	}
	if d.st.Network.State != "up" {
		t.Fatalf("基线应为 up: %s", d.st.Network.State)
	}
	if h, _ := computeHealth(d.st, true, plane.ins.Status); h != "ok" {
		t.Fatalf("基线健康值应为 ok: %s", h)
	}
	baseline := d.fingerprint
	verified := d.st.LastVerified

	// --- 1. The other module takes our connmark bit.
	plane.ins = conflictInspection(lease)
	d.onNetlink(events.Event{Kinds: []string{"rule"}})
	if plane.commits != 0 || plane.applyCall != 0 || base.removeCount() != 0 {
		t.Fatalf("冲突期间不得迁移/覆盖/拆除: commits=%d apply=%d remove=%d",
			plane.commits, plane.applyCall, base.removeCount())
	}
	if d.st.Network.State == "up" {
		t.Fatal("确认冲突时不得报 up")
	}
	if d.st.Network.Detail == nil || !strings.Contains(*d.st.Network.Detail, "--to-ports 1080") {
		t.Fatalf("状态细节必须列明冲突对象: %v", d.st.Network.Detail)
	}
	if h, ei := computeHealth(d.st, true, plane.ins.Status); h != "degraded" {
		t.Fatalf("冲突必须报告为 degraded，实际 %s: %+v", h, ei)
	}
	if d.st.LastVerified != verified {
		t.Errorf("冲突核验不得刷新 last_verified: %d -> %d", verified, d.st.LastVerified)
	}
	if d.fingerprint != baseline {
		t.Errorf("冲突观测不得改写指纹基线: %q -> %q", baseline, d.fingerprint)
	}
	// A bounded re-query is scheduled inside the unchanged 2/5/15s budget.
	if d.netDue.IsZero() || d.st.Retry.Network.Attempts != 1 {
		t.Fatalf("冲突应排期一次有界重查: due=%v retry=%+v", d.netDue, d.st.Retry.Network)
	}
	if d.st.Retry.Network.NextAt != d.netDue.Unix() {
		t.Errorf("高精度与持久化截止时间应一致: %v %d", d.netDue, d.st.Retry.Network.NextAt)
	}
	// An event storm during the conflict reuses the pending deadline.
	for i := 0; i < 4; i++ {
		d.onNetlink(events.Event{Kinds: []string{"rule"}})
	}
	if d.st.Retry.Network.Attempts != 1 || plane.commits != 0 || plane.applyCall != 0 {
		t.Fatalf("冲突期间的事件不得叠加消耗预算或触发提交: %+v commits=%d apply=%d",
			d.st.Retry.Network, plane.commits, plane.applyCall)
	}

	// --- 2. The conflict is gone, but the preflight now prefers another bit
	//        than the lease uses. That is not a conflict: no write, health ok.
	d.st.LastVerified = 1 // sentinel, so a refreshed verification is visible
	plane.ins = healthyInspection(lease, "0x20000000")
	d.onNetlink(events.Event{Kinds: []string{"rule"}})
	if plane.commits != 0 || plane.applyCall != 0 || base.removeCount() != 0 {
		t.Fatalf("首选位漂移不是冲突，不得迁移: commits=%d apply=%d remove=%d",
			plane.commits, plane.applyCall, base.removeCount())
	}
	if d.st.Network.State != "up" {
		t.Fatalf("首选位漂移后状态应回到 up: %s", d.st.Network.State)
	}
	if h, _ := computeHealth(d.st, true, plane.ins.Status); h != "ok" {
		t.Fatalf("首选位漂移不得影响健康值: %s", h)
	}
	if d.st.Network.Detail != nil {
		t.Errorf("恢复后应清空状态细节: %v", *d.st.Network.Detail)
	}
	if !d.netDue.IsZero() || d.st.Retry.Network.NextAt != 0 || d.st.Retry.Network.Attempts != 0 {
		t.Errorf("恢复后应清空重查排期: %+v due=%v", d.st.Retry.Network, d.netDue)
	}
	if d.st.LastVerified == 1 {
		t.Error("恢复后的核对应刷新 last_verified")
	}

	// --- 3. An unreadable preflight is still an unknown answer: zero writes and
	//        the entries stay, exactly as before.
	plane.ins = &netrules.Inspection{Probe: &netrules.ProbeResult{State: "unknown",
		Unknown: []string{"iptables -t nat -S 失败"}}, Lease: lease}
	d.onNetlink(events.Event{Kinds: []string{"rule"}})
	if plane.commits != 0 || plane.applyCall != 0 || base.removeCount() != 0 {
		t.Fatalf("未知预检不得写入: commits=%d apply=%d remove=%d",
			plane.commits, plane.applyCall, base.removeCount())
	}
	if d.st.Network.State != "unknown" {
		t.Fatalf("未知预检应降级为 unknown，实际 %s", d.st.Network.State)
	}
	if d.st.Retry.Network.Attempts != 1 {
		t.Errorf("未知降级应重新消耗一次重查预算: %+v", d.st.Retry.Network)
	}
}
