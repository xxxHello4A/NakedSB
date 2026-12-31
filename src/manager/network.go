// Network events and the transparent-proxy data plane: netlink reconciliation,
// apply/remove with the independent 2/5/15s budget, and the verification that
// keeps monitors.netlink and state.Network honest.
//
// One event is reconciled from one read-only observation: the three-state
// preflight (ready / conflict / unknown) plus the lease verification, both
// evaluated over a single shared read set. An untrusted answer never withdraws
// anything, never rewrites the fingerprint baseline and never touches the lease;
// only a complete verification refreshes last_verified and clears the watcher's
// missed-message flag. Writes go through Apply, which enforces its own
// preflight before releasing anything the lease owns — the event path never
// tears the takeover down ahead of it.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"nakedsb.local/manager/internal/events"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

// netInspector is the strong observation path of *netrules.Manager: the
// three-state preflight and the lease verification over one shared read set,
// so an event reads every table at most once. Test data planes do not implement
// it; they fall back to the Probe/Status pair of the dataPlane interface.
type netInspector interface {
	Inspect(ctx context.Context) (*netrules.Inspection, error)
}

// netApplier is the commit path of *netrules.Manager that reuses an inspection
// the event already made. Both are optional interfaces on purpose: the
// dataPlane contract stays unchanged.
type netApplier interface {
	ApplyInspected(ctx context.Context, scope netrules.Scope, ins *netrules.Inspection) error
}

// ownedReadyPlane proves the transparent listeners belong to this exact core
// process (pid, start time, every listening inode). It is the last read-back
// step before anything is reported as up.
type ownedReadyPlane interface {
	OwnedReady(v4, v6 bool) bool
}

// listenerSummaryPlane renders the per-family listener verification verdict for
// startup-timeout logs. It is optional: test data planes without it only get
// the generic message.
type listenerSummaryPlane interface {
	ListenerSummary(v4, v6 bool) string
}

// currentScope maps the persisted desired scope onto the data plane scope.
func (d *daemon) currentScope() netrules.Scope {
	return desiredScope(d.st.Desired)
}

// setNetRetry keeps the high-resolution in-memory deadline and the persisted
// second-based deadline in lockstep. The daemon's timer reads the in-memory
// value (d.netDue); state.json keeps the coarse one for diagnostics.
func (d *daemon) setNetRetry(due time.Time) {
	if due.IsZero() {
		d.netDue = time.Time{}
		d.st.Retry.Network.NextAt = 0
		return
	}
	d.netDue = due
	d.st.Retry.Network.NextAt = due.Unix()
}

// netRetryDeadline is the next network reconciliation deadline: the
// high-resolution value when present, the persisted one otherwise (a state file
// written by an older manager only has the latter). The persisted next_at is the
// switch that arms the timer, exactly like the daemon's nextDeadline/onTimer.
func (d *daemon) netRetryDeadline() time.Time {
	if d.st.Retry.Network.NextAt <= 0 {
		return time.Time{}
	}
	if !d.netDue.IsZero() {
		return d.netDue
	}
	return time.Unix(d.st.Retry.Network.NextAt, 0)
}

// netRetryDue reports whether the network deadline has passed.
func (d *daemon) netRetryDue(now time.Time) bool {
	due := d.netRetryDeadline()
	return !due.IsZero() && !now.Before(due)
}

// clearNetRetry drops a scheduled retry and reopens the budget. It is used when
// the takeover is verified up (nothing left to retry) and when the budget is
// explicitly reopened (sb recover, a fresh core generation, a confirmed change).
func (d *daemon) clearNetRetry() {
	d.st.Retry.Network = store.RetryBudget{}
	d.setNetRetry(time.Time{})
}

// netBudgetSpent reports that the takeover budget is exhausted: no ordinary
// event may re-apply the rules until a confirmed relevant change or sb recover.
func (d *daemon) netBudgetSpent() bool {
	return d.st.Retry.Network.Attempts >= len(netBackoff) && d.st.Retry.Network.NextAt == 0
}

// applyNetwork installs the takeover for the current desired scope. force
// reopens the retry budget and is reserved for confirmed relevant changes: a
// fresh core generation, a scope/user action or sb recover. Ordinary events
// never reopen it and never re-apply once it is spent.
func (d *daemon) applyNetwork(force bool) error {
	scope := d.currentScope()
	if scope.Kind == netrules.ScopeOff {
		return d.removeNetwork()
	}
	if force {
		d.clearNetRetry()
	} else if d.netBudgetSpent() {
		d.log.Log("net", "warn", "接管重试预算已用尽，跳过本次应用（等待网络变化或 sb recover）")
		return &netrules.Error{Stage: "network.budget", Kind: netrules.KindUnknown,
			Cause: "接管重试预算已用尽（" + strconv.Itoa(len(netBackoff)) + " 次）", Retryable: false,
			Hint: "处理原因后执行 sb recover"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	return d.commitNetwork(ctx, scope, func() error { return d.nr.Apply(ctx, scope) })
}

// commitNetwork runs one write path, verifies the result by reading it back and
// books either the verified success or the bounded retry. Nothing is reported
// as up before the read-back passed.
func (d *daemon) commitNetwork(ctx context.Context, scope netrules.Scope, apply func() error) error {
	var err error
	if scopeHasUIDList(scope.Kind) {
		// Both list kinds are backed by persisted {package, uid, user} entries:
		// the identities are re-verified on every takeover, not only on save.
		err = d.revalidateScope(scope)
	}
	if err == nil {
		err = apply()
	}
	if err == nil {
		err = d.readBackNetwork()
	}
	if err == nil {
		now := time.Now().Unix()
		d.st.Network.State = "up"
		d.st.Network.Detail = nil
		d.st.Network.UpdatedAt = now
		d.st.Network.V4, d.st.Network.V6 = true, true
		if lease, lerr := netrules.LoadLease(d.p.Lease); lerr == nil && lease != nil {
			d.st.Network.V4, d.st.Network.V6 = lease.V4, lease.V6
		}
		d.st.LastVerified = now
		d.clearNetRetry()
		if d.nl != nil {
			d.nl.Suppress(time.Now().Add(1500 * time.Millisecond))
		}
		d.persistNet("接管成功")
		d.log.Log("net", "info", "接管已建立 scope=%s", scope.String())
		return nil
	}
	// Failure: keep the user's scope, record the reason and plan a retry.
	var ne *netrules.Error
	retryable := true
	if errors.As(err, &ne) {
		retryable = ne.Retryable
	}
	d.st.Network.State = networkStateFromError(err)
	detail := d.errCause(err)
	d.st.Network.Detail = &detail
	d.st.Network.UpdatedAt = time.Now().Unix()
	if !retryable {
		d.st.Retry.Network.Reason = &detail
		d.st.Retry.Network.Attempts = len(netBackoff)
		d.setNetRetry(time.Time{})
		d.persistNet("接管失败")
		d.log.Log("net", "error", "接管失败（不可重试）: %s", detail)
		return err
	}
	if d.st.Retry.Network.Attempts >= len(netBackoff) {
		d.st.Retry.Network.Reason = &detail
		d.setNetRetry(time.Time{})
		d.persistNet("接管预算用尽")
		d.log.Log("net", "error", "接管重试预算用尽: %s", detail)
		return err
	}
	delay := netBackoff[d.st.Retry.Network.Attempts]
	d.st.Retry.Network.Attempts++
	d.st.Retry.Network.Reason = &detail
	d.setNetRetry(time.Now().Add(delay))
	d.persistNet("接管重试排期")
	d.log.Log("net", "warn", "接管失败，第 %d/%d 次重试将在 %s 后: %s", d.st.Retry.Network.Attempts, len(netBackoff), delay, detail)
	return err
}

// readBackNetwork is the second half of the write verification: the lease must
// be active on disk and, when the data plane can prove it, the transparent
// listeners must belong to this exact core process. Data planes that cannot
// prove listener ownership (the test doubles) only have the Apply verdict.
func (d *daemon) readBackNetwork() error {
	or, ok := d.nr.(ownedReadyPlane)
	if !ok {
		return nil
	}
	lease, lerr := netrules.LoadLease(d.p.Lease)
	if lerr != nil || lease == nil {
		cause := "接管后无法读取租约，无法确认所有权"
		if lerr != nil {
			cause += ": " + lerr.Error()
		}
		return &netrules.Error{Stage: "network.verify", Kind: netrules.KindUnknown, Cause: cause, Retryable: true,
			Hint: "检查 run 目录与 ip/iptables 权限后重试"}
	}
	if lease.Hybrid != (d.st.Desired.Mode == "hybrid") {
		return &netrules.Error{Stage: "network.verify", Kind: netrules.KindVerify, Cause: "租约模式与当前配置不一致"}
	}
	if lease.State != netrules.LeaseActive {
		return &netrules.Error{Stage: "network.verify", Kind: netrules.KindVerify,
			Cause: "租约未处于 active 状态: " + lease.State, Retryable: true, Hint: "执行 sb recover"}
	}
	if !or.OwnedReady(lease.V4, lease.V6) {
		return &netrules.Error{Stage: "network.verify", Kind: netrules.KindNoListener,
			Cause: "透明监听未通过归属核验（PID/启动时间/全部 inode）", Retryable: true,
			Hint: "检查透明监听（混合模式 TCP 7892、UDP 7893），再执行 sb recover"}
	}
	return nil
}

func networkStateFromError(err error) string {
	var ne *netrules.Error
	if errors.As(err, &ne) {
		switch ne.Kind {
		case netrules.KindOrphan:
			return "orphan"
		case netrules.KindUnknown:
			return "unknown"
		}
	}
	return "partial"
}

func netErrInfo(err error) *ErrorInfo {
	var ne *netrules.Error
	if errors.As(err, &ne) {
		return &ErrorInfo{Stage: ne.Stage, Kind: ne.Kind, Cause: ne.Cause, Retryable: ne.Retryable, Hint: ne.Hint, Detail: ne.Detail}
	}
	return &ErrorInfo{Stage: "network", Cause: err.Error(), Retryable: true, Hint: "执行 sb doctor"}
}

// removeNetwork tears the takeover down. Only objects the lease proves are
// touched (netrules.Remove enforces that); a failure keeps the lease and reports
// the residue: it is never reported as success.
func (d *daemon) removeNetwork() error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := d.nr.Remove(ctx); err != nil {
		detail := d.errCause(err)
		d.st.Network.Detail = &detail
		var ne *netrules.Error
		switch {
		case errors.As(err, &ne) && ne.Kind == netrules.KindOrphan:
			d.st.Network.State = "orphan"
		case errors.As(err, &ne) && ne.Kind == netrules.KindUnknown:
			d.st.Network.State = "unknown"
		default:
			d.st.Network.State = "partial"
		}
		d.st.Network.UpdatedAt = time.Now().Unix()
		d.persistNet("撤销失败")
		d.log.Log("net", "error", "撤销接管失败，保留租约: %s", detail)
		return err
	}
	d.st.Network.State = "down"
	d.st.Network.Detail = nil
	d.st.Network.V4 = false
	d.st.Network.V6 = false
	d.st.Network.UpdatedAt = time.Now().Unix()
	d.st.LastVerified = time.Now().Unix()
	d.clearNetRetry()
	if d.nl != nil {
		d.nl.Suppress(time.Now().Add(1500 * time.Millisecond))
	}
	d.persistNet("撤销完成")
	return nil
}

// netObservation is the trusted-untrusted picture one netlink event works from.
type netObservation struct {
	probe  *netrules.ProbeResult
	status *netrules.Status
	lease  *netrules.Lease
	insp   *netrules.Inspection
	// err is a failure of the observation itself (transport error or an
	// unparsable lease): ownership and shape are unknown.
	err error
}

// trusted reports whether the observation rests on complete, readable answers.
func (o netObservation) trusted() bool {
	return o.err == nil && o.probe != nil && o.probe.State != "unknown"
}

// shapeKnown reports whether the directly connected subnets of this
// observation can be trusted: only a ready preflight discovers them, so a
// conflict or an orphan (which abort before LAN discovery) must never become
// the fingerprint baseline.
func (o netObservation) shapeKnown() bool {
	return o.trusted() && o.probe.Ready()
}

// cause renders why an observation cannot be trusted.
func (o netObservation) cause() string {
	if o.err != nil {
		return "读取失败: " + o.err.Error()
	}
	if o.probe == nil {
		return "预检没有返回结果"
	}
	var parts []string
	parts = append(parts, o.probe.Unknown...)
	switch {
	case o.status == nil:
		parts = append(parts, "状态核验没有返回结果")
	case o.status.State == "unknown" || o.status.Problem == netrules.ProblemUnknown:
		if len(o.status.Detail) > 0 {
			parts = append(parts, o.status.Detail...)
		} else {
			parts = append(parts, "状态未知")
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "状态未知")
	}
	return strings.Join(parts, "; ")
}

// resourceConflict lists the confirmed coexistence conflicts of this
// observation, or nil when there is none. A conflict means another module now
// claims a resource the active lease actually uses — its mark bit (in hybrid
// mode including a foreign nat rule reading the same connmark), its RPDB
// priority, its routing table or its transparent port. It is neither damage of
// our own objects nor an unreadable answer, and a candidate that merely prefers
// another mark is not a conflict.
func (o netObservation) resourceConflict() []string {
	if o.probe != nil && len(o.probe.Conflicts) > 0 {
		return append([]string(nil), o.probe.Conflicts...)
	}
	if o.status == nil {
		return nil
	}
	if o.status.Problem != netrules.ProblemConflict && o.status.V4.Problem != netrules.ProblemConflict &&
		o.status.V6.Problem != netrules.ProblemConflict {
		return nil
	}
	if len(o.status.Detail) == 0 {
		return []string{"接管资源与其它模块冲突"}
	}
	return append([]string(nil), o.status.Detail...)
}

// observeNetwork performs the single read-only observation of one event.
func (d *daemon) observeNetwork(ctx context.Context) netObservation {
	if ins, ok := d.nr.(netInspector); ok {
		i, err := ins.Inspect(ctx)
		if err != nil || i == nil {
			if err == nil {
				err = errors.New("预检没有返回结果")
			}
			return netObservation{err: err}
		}
		obs := netObservation{probe: i.Probe, status: i.Status, lease: i.Lease, insp: i}
		if i.LeaseErr != nil {
			// An unparsable lease means ownership cannot be proven at all.
			obs.err = fmt.Errorf("旧租约不可解析: %v", i.LeaseErr)
		}
		return obs
	}
	// Fallback for the dataPlane interface: the probe and the verification are
	// separate calls and no lease visibility is available.
	probe, err := d.nr.Probe(ctx)
	if err != nil || probe == nil {
		if err == nil {
			err = errors.New("预检没有返回结果")
		}
		return netObservation{err: err}
	}
	obs := netObservation{probe: probe}
	if probe.State == "unknown" {
		return obs
	}
	st, serr := d.nr.Status(ctx)
	if serr != nil || st == nil {
		if serr == nil {
			serr = errors.New("状态查询没有返回结果")
		}
		obs.err = serr
		return obs
	}
	obs.status = st
	return obs
}

// netFingerprint identifies the relevant network shape: directly connected
// subnets, the IPv4 default interfaces and the IPv6 default interface. Only a
// trusted observation contributes its subnets; an unknown preflight never
// produces an empty "shape" that could overwrite the baseline.
func (d *daemon) netFingerprint(obs netObservation) string {
	parts := []string{}
	if entries, err := os.ReadDir(d.p.ProcDir + "/net"); err == nil {
		for _, e := range entries {
			switch e.Name() {
			case "route", "ipv6_route":
				if data, err := os.ReadFile(d.p.ProcDir + "/net/" + e.Name()); err == nil {
					parts = append(parts, e.Name()+":"+fingerprintRoute(e.Name(), string(data)))
				}
			}
		}
	}
	if obs.shapeKnown() {
		parts = append(parts, "lan4="+strings.Join(obs.probe.LAN4, ","), "lan6="+strings.Join(obs.probe.LAN6, ","))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

// fingerprintRoute extracts default-route interfaces from /proc/net files.
// Limitation: two networks sharing the same subnet and the same interface
// produce the same LAN exception set, so no rule rebuild is required: outbound
// interface selection is left to the kernel/netd policy routing (in the Root
// TPROXY + GID 17999 architecture auto_detect_interface is normally left off,
// because SO_BINDTODEVICE can pin the old interface after a switch). A rebuild
// is only triggered when the LAN subnets actually change, which is when the
// TPROXY exceptions must change too.
func fingerprintRoute(name, content string) string {
	var ifaces []string
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if name == "route" {
			// Iface Destination Gateway Flags ...
			if len(f) >= 8 && f[1] == "00000000" {
				ifaces = append(ifaces, f[0])
			}
		} else {
			// ipv6_route: dest(32) prefix(2) src(32) prefix(2) next hop(32) metric ref use flags iface
			if len(f) >= 10 && strings.Trim(f[0], "0") == "" && f[1] == "00" && f[9] != "lo" {
				ifaces = append(ifaces, f[9])
			}
		}
	}
	sort.Strings(ifaces)
	return strings.Join(ifaces, ",")
}

// lanNeedsUpdate reports whether the active lease records different directly
// connected subnets than the trusted observation. That is the only case the
// incremental LAN exception path handles; without lease visibility (test
// planes) there is nothing to compare.
func (d *daemon) lanNeedsUpdate(obs netObservation) bool {
	if !obs.shapeKnown() || obs.lease == nil || obs.lease.State != netrules.LeaseActive {
		return false
	}
	return !equalStringSlices(obs.lease.LAN4, obs.probe.LAN4) || !equalStringSlices(obs.lease.LAN6, obs.probe.LAN6)
}

// applyInspected commits through the inspection the event already made, so the
// mangle table and the RPDB rules are not read a second time.
func (d *daemon) applyInspected(ctx context.Context, scope netrules.Scope, obs netObservation) error {
	if obs.insp != nil {
		if ap, ok := d.nr.(netApplier); ok {
			return ap.ApplyInspected(ctx, scope, obs.insp)
		}
	}
	return d.nr.Apply(ctx, scope)
}

// markVerified clears the watcher's missed-message flag. It is only ever called
// after a complete verification succeeded; an unknown or failed reconciliation
// keeps the flag so the next event re-verifies.
func (d *daemon) markVerified(st events.WatcherStatus) {
	if st.Verify && d.nl != nil {
		d.nl.MarkVerified()
	}
}

// verifiedNetwork books a verified, unchanged takeover: the rules are not
// touched, the state only changes when something actually differs, and
// last_verified is refreshed because the verification really happened.
func (d *daemon) verifiedNetwork(ev events.Event, st events.WatcherStatus) {
	now := time.Now().Unix()
	changed := false
	if d.st.Network.State != "up" {
		d.st.Network.State = "up"
		changed = true
	}
	if d.st.Network.Detail != nil {
		d.st.Network.Detail = nil
		changed = true
	}
	if d.st.LastVerified != now {
		d.st.LastVerified = now
		changed = true
	}
	if d.st.Retry.Network.Attempts != 0 || d.st.Retry.Network.NextAt != 0 ||
		d.st.Retry.Network.Reason != nil || !d.netDue.IsZero() {
		d.clearNetRetry()
		changed = true
	}
	d.markVerified(st)
	if changed {
		d.persistNet("核对无差异")
	}
	d.log.Log("net", "debug", "netlink 事件已核对，无差异 kinds=%s overflow=%t", strings.Join(ev.Kinds, ","), ev.Overflow)
}

// verifiedOff books a verified "nothing is installed" state for scope off.
func (d *daemon) verifiedOff(ev events.Event, st events.WatcherStatus) {
	now := time.Now().Unix()
	changed := false
	if d.st.Network.State != "down" {
		d.st.Network.State = "down"
		changed = true
	}
	if d.st.Network.Detail != nil {
		d.st.Network.Detail = nil
		changed = true
	}
	d.st.Network.V4, d.st.Network.V6 = false, false
	if d.st.LastVerified != now {
		d.st.LastVerified = now
		changed = true
	}
	if d.st.Retry.Network.Attempts != 0 || d.st.Retry.Network.NextAt != 0 ||
		d.st.Retry.Network.Reason != nil || !d.netDue.IsZero() {
		d.clearNetRetry()
		changed = true
	}
	d.markVerified(st)
	if changed {
		d.persistNet("核对无接管")
	}
	d.log.Log("net", "debug", "netlink 事件已核对，确认无接管 kinds=%s", strings.Join(ev.Kinds, ","))
}

// scheduleNetRetry books one bounded re-query inside the existing 2/5/15s
// budget: a pending deadline is reused, so an event storm never spends more
// than the budget, and an exhausted budget schedules nothing. It returns the
// note for the log line and whether anything changed.
func (d *daemon) scheduleNetRetry(cause string) (string, bool) {
	if !d.netRetryDeadline().IsZero() {
		return "已有排期，等待本次核对", false
	}
	if d.st.Retry.Network.Attempts >= len(netBackoff) {
		return "重查预算已用尽，等待确认的网络变化或 sb recover", false
	}
	delay := netBackoff[d.st.Retry.Network.Attempts]
	d.st.Retry.Network.Attempts++
	reason := cause
	d.st.Retry.Network.Reason = &reason
	d.setNetRetry(time.Now().Add(delay))
	return "第 " + strconv.Itoa(d.st.Retry.Network.Attempts) + "/" + strconv.Itoa(len(netBackoff)) +
		" 次重查将在 " + delay.String() + " 后", true
}

// conflictedNetwork records a confirmed coexistence conflict: another module
// now claims a resource the active lease uses. It is not an unreadable answer
// and not damage of our own objects, so every entry, hook, RPDB rule and route
// the lease owns stays exactly as it is: nothing is migrated to the preferred
// candidate, nothing is overwritten and nothing is withdrawn (zero writes).
// The state is reported as degraded with the offending objects named, and a
// bounded re-query inside the same 2/5/15s budget lets the state return to up
// once the resource is free again.
func (d *daemon) conflictedNetwork(ev events.Event, details []string) {
	cause := "接管资源与其它模块冲突: " + strings.Join(details, "; ")
	now := time.Now().Unix()
	changed := false
	if d.st.Network.State != "partial" {
		d.st.Network.State = "partial"
		changed = true
	}
	if d.st.Network.Detail == nil || *d.st.Network.Detail != cause {
		d.st.Network.Detail = &cause
		changed = true
	}
	if d.st.Network.UpdatedAt != now {
		d.st.Network.UpdatedAt = now
		changed = true
	}
	note, scheduled := d.scheduleNetRetry(cause)
	changed = changed || scheduled
	if changed {
		d.persistNet("接管资源冲突")
	}
	d.log.Log("net", "warn", "接管资源已被其它模块占用，保留全部入口与租约且未做任何写入 kinds=%s overflow=%t: %s（%s）",
		strings.Join(ev.Kinds, ","), ev.Overflow, cause, note)
}

// degradeNetwork records an untrusted reconciliation. It writes nothing: no rule
// is withdrawn, the last trusted fingerprint baseline and the lease stay as they
// are, last_verified is not refreshed and the missed-message flag is kept. A
// bounded re-query is scheduled inside the existing 2/5/15s budget; an event
// storm never spends more than that budget because a pending deadline is reused.
func (d *daemon) degradeNetwork(ev events.Event, obs netObservation) {
	cause := obs.cause()
	now := time.Now().Unix()
	changed := false
	if d.st.Network.State != "unknown" {
		d.st.Network.State = "unknown"
		changed = true
	}
	if d.st.Network.Detail == nil || *d.st.Network.Detail != cause {
		d.st.Network.Detail = &cause
		changed = true
	}
	if d.st.Network.UpdatedAt != now {
		d.st.Network.UpdatedAt = now
		changed = true
	}
	note, scheduled := d.scheduleNetRetry(cause)
	changed = changed || scheduled
	if changed {
		d.persistNet("网络降级")
	}
	d.log.Log("net", "warn", "网络核对结果不可信，保留现有规则、指纹基线与租约且未做任何写入 kinds=%s overflow=%t: %s（%s）",
		strings.Join(ev.Kinds, ","), ev.Overflow, cause, note)
}

// reconcileScopeOff handles an event while the desired scope is off: only a
// verified picture may withdraw the takeover.
func (d *daemon) reconcileScopeOff(ev events.Event, st events.WatcherStatus, obs netObservation) {
	if obs.status == nil || obs.status.State == "unknown" || obs.status.Problem == netrules.ProblemUnknown {
		d.degradeNetwork(ev, obs)
		return
	}
	if obs.status.State == "down" {
		d.verifiedOff(ev, st)
		return
	}
	if err := d.removeNetwork(); err != nil {
		d.log.Log("net", "error", "期望关闭接管但撤销失败，保留租约: %s", d.errCause(err))
		return
	}
	d.markVerified(st)
}

// syncNetlinkStatus mirrors the watcher's own state into monitors.netlink. The
// watcher owns the fixed 10s x 3 rebuild policy and reports up/limited/failed
// itself; the daemon never hides a lost subscription and never replaces it with
// polling.
func (d *daemon) syncNetlinkStatus(ev events.Event) events.WatcherStatus {
	if d.nl == nil {
		return events.WatcherStatus{State: events.StateFailed, Err: "netlink 未订阅"}
	}
	st := d.nl.Status()
	if st.State == "" {
		st.State = ev.State
	}
	if st.State == "" {
		st.State = events.StateFailed
	}
	prev := d.st.Monitors.Netlink
	if st.State != prev {
		d.st.Monitors.Netlink = st.State
		d.persist()
		switch st.State {
		case events.StateFailed:
			d.log.Log("net", "error", "netlink 订阅失效（状态 failed，无轮询兜底）: %s", st.Err)
		case events.StateLimited:
			d.log.Log("net", "warn", "netlink 事件可能丢失（状态 limited，overflow=%d），重新核对网络", st.Overflows)
		default:
			d.log.Log("net", "info", "netlink 订阅恢复（状态 up，重建尝试 %d 次）", st.Attempts)
		}
	}
	if st.Rebuild {
		d.log.Log("net", "debug", "netlink 正在按固定策略重建（第 %d 次）: %s", st.Attempts, st.Err)
	}
	return st
}

// restartNetlink replaces a subscription that gave up. It is one
// user-triggered attempt (sb recover), never a periodic retry.
func (d *daemon) restartNetlink() error {
	if d.nl != nil {
		if !d.nl.NeedRebuild() && d.nl.Status().State != events.StateFailed {
			return nil
		}
		_ = d.nl.Close()
		d.nl = nil
		d.nlCh = nil
	}
	nl, err := d.newNetlinkWatcher()
	if err != nil {
		d.st.Monitors.Netlink = events.StateFailed
		d.persist()
		return err
	}
	d.attachNetlink(nl)
	go nl.Run()
	d.persist()
	d.log.Log("net", "info", "netlink 订阅已重建，状态 %s", d.st.Monitors.Netlink)
	return nil
}

// onNetlink reacts to a coalesced link/addr/route/rule change. It never
// restarts the core: only the local exceptions or the takeover are refreshed.
// The first event always triggers one verification, because no baseline exists
// yet; after that only a real fingerprint change reopens the takeover budget.
func (d *daemon) onNetlink(ev events.Event) {
	if d.blocked != nil || d.moduleDisabled {
		return
	}
	st := d.syncNetlinkStatus(ev)
	if !d.st.Desired.Running || !d.sup.Running() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	scope := d.currentScope()
	obs := d.observeNetwork(ctx)

	// 1. An untrusted observation changes nothing at all.
	if !obs.trusted() {
		d.degradeNetwork(ev, obs)
		return
	}

	// 2. The fingerprint baseline only advances on an observation that really
	//    discovered the shape; an untrusted event never overwrites it.
	fp := d.netFingerprint(obs)
	first := !d.fpKnown
	changed := first || fp != d.fingerprint
	if obs.shapeKnown() {
		d.fingerprint, d.fpKnown = fp, true
	}
	// A changed shape (not the first event that only sets the baseline) is a
	// confirmed relevant change: it may reopen the takeover budget.
	confirmed := changed && !first && obs.shapeKnown()

	// 3. Scope off: withdrawing the takeover needs a verified picture.
	if scope.Kind == netrules.ScopeOff {
		d.reconcileScopeOff(ev, st, obs)
		return
	}

	// 4. The verification itself must be trustworthy: an unknown health answer
	//    is degraded, never a reason to withdraw or rewrite anything.
	if obs.status == nil || obs.status.State == "unknown" || obs.status.Problem == netrules.ProblemUnknown {
		d.degradeNetwork(ev, obs)
		return
	}
	// 4b. A confirmed coexistence conflict is a verified conclusion, not an
	//     unreadable answer: another module claims the mark bit, RPDB priority,
	//     routing table or hook the active lease uses. The entries stay, the
	//     lease stays, nothing is migrated, overwritten or withdrawn, and the
	//     state is reported as degraded with the offending objects named.
	if details := obs.resourceConflict(); len(details) > 0 {
		d.conflictedNetwork(ev, details)
		return
	}
	ns := obs.status
	if ns.Up() && scopeMatches(ns.Scope, d.st.Desired) {
		if d.lanNeedsUpdate(obs) {
			// Only the connected subnets changed: rewrite the LAN exception
			// block in place. Every hook, chain, RPDB rule and route stays.
			if confirmed {
				d.clearNetRetry()
			}
			d.log.Log("net", "info", "netlink 事件：局域网子网变化，只改写例外块 kinds=%s overflow=%t",
				strings.Join(ev.Kinds, ","), ev.Overflow)
			if err := d.commitNetwork(ctx, scope, func() error { return d.applyInspected(ctx, scope, obs) }); err != nil {
				d.log.Log("net", "error", "局域网例外更新失败: %s", d.errCause(err))
				return
			}
			d.markVerified(st)
			return
		}
		// No rule is written; only the verification result is recorded.
		d.verifiedNetwork(ev, st)
		return
	}

	// 5. The takeover is missing or damaged: repair inside the bounded budget.
	//    Anything the lease owns is released by Apply itself, after its own
	//    three-state preflight; the event path never pre-withdraws the entry.
	d.log.Log("net", "info", "netlink 变化 kinds=%s overflow=%t first=%t changed=%t state=%s",
		strings.Join(ev.Kinds, ","), ev.Overflow, first, changed, ns.State)
	if confirmed {
		d.clearNetRetry()
	} else if !d.netRetryDeadline().IsZero() {
		return // a bounded retry is already scheduled
	} else if d.netBudgetSpent() {
		return
	}
	if err := d.commitNetwork(ctx, scope, func() error { return d.applyInspected(ctx, scope, obs) }); err != nil {
		d.log.Log("net", "error", "netlink 事件后恢复接管失败: %s", d.errCause(err))
		return
	}
	d.markVerified(st)
}
