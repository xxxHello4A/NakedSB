package netrules

import "context"

// Inspection is the single read-only observation one reconciliation pass works
// from: the three-state preflight plus, whenever the reads were trustworthy, the
// verified lease state. Both are evaluated over one shared read set, so a
// netlink event reads every table at most once and never mixes two snapshots of
// the same table.
//
// An untrusted answer (any unreadable table, an unparsable lease) is reported
// as such: Probe is nil or Probe.State == "unknown", and Status is left nil
// because no verification can be trusted. The caller must then keep the
// installed rules, the last trusted fingerprint and the lease untouched.
type Inspection struct {
	Probe    *ProbeResult
	Lease    *Lease
	LeaseErr error
	Status   *Status
	rs       *readSet
}

// Trusted reports whether the observation is based on complete answers: every
// query succeeded and the lease, when present, is parsable.
func (i *Inspection) Trusted() bool {
	if i == nil || i.Probe == nil || i.LeaseErr != nil {
		return false
	}
	return i.Probe.State != "unknown"
}

// ShapeKnown reports whether the directly connected subnets of this observation
// can be trusted. Only a ready preflight discovers them; a conflict or an
// orphan aborts before LAN discovery, so an empty list there proves nothing and
// must never become the fingerprint baseline.
func (i *Inspection) ShapeKnown() bool {
	return i != nil && i.Probe != nil && i.Probe.Ready()
}

// Inspect performs the read-only observation used by the event path: the
// three-state preflight and the lease verification over one read set. It never
// writes anything. The returned error is only a transport failure of the
// preflight itself; a preflight verdict of unknown is reported inside the
// Inspection so the caller can treat both the same way.
func (m *Manager) Inspect(ctx context.Context) (*Inspection, error) {
	rs := m.newReadSet()
	l, lerr := LoadLease(m.leasePath)
	// An unparsable lease is never treated as "no lease": ownership is unknown,
	// so the preflight runs without ownership and the caller must not act.
	in := &Inspection{Lease: l, LeaseErr: lerr, rs: rs}
	probeLease := l
	if lerr != nil {
		probeLease = nil
	}
	probe, err := m.probeWith(ctx, probeLease, rs)
	if err != nil {
		return in, err
	}
	in.Probe = probe
	if probe.State == "unknown" {
		// Unreadable answers: the shape is unknown and no verification of the
		// lease could be trusted either, so the read-only pass stops here.
		return in, nil
	}
	in.Status, _ = m.statusWith(ctx, rs, l, lerr)
	return in, nil
}
