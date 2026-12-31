package netrules

import (
	"context"
	"strconv"
	"strings"
)

// Coexistence: what the lease uses must stay exclusive.
//
// The verification of the lease proves that our own objects are present and
// intact, and that nothing foreign jumps into our chains. It does not prove
// that the resources those objects depend on are still ours alone: another
// module can add a rule later that writes or matches the mark bit we use (in
// hybrid mode the connmark is the handover between the classification chain
// and the nat redirect, so a foreign nat rule reading it competes with us),
// take the RPDB priority we installed, point its own rule at our routing
// table, or install its own TPROXY into our port. None of that damages our
// objects — they still read back exactly as the model says — so it is checked
// separately and reported as a conflict that names the offending object.
//
// The check is always made against the resources the active lease actually
// uses, never against what a fresh preflight would prefer: another candidate
// bit being occupied is not a conflict, and a preferred bit becoming free
// again is not one either.

// markContention is one foreign rule that writes or matches a fwmark value. It
// occupies every bit its mask covers, so a lease whose bit overlaps shares the
// mark with another module.
type markContention struct {
	// Family is the address family the rule lives in (4 or 6).
	Family int
	// Mask is the set of bits the rule writes or matches.
	Mask uint32
	// Mode tells a written mark ("写入") from a matched one ("匹配").
	Mode string
	// Where names the binary, table and chain of the rule.
	Where string
	// Line is the literal rule, so the operator can find the object.
	Line string
}

// markContentions lists every foreign rule of the given snapshots that writes
// a fwmark or, in hybrid mode, matches one: the connmark a nat rule reads is
// the same handover our own redirect rule relies on. Rules the lease owns are
// skipped — they are ours — and so are NakedSB's own chains.
//
// The scan is limited to the chains that can act on locally generated traffic
// (OUTPUT and everything reachable from it, plus the nat table of hybrid mode),
// exactly like the candidate search of the preflight: a foreign rule elsewhere
// does not compete with our mark.
func markContentions(lease *Lease, m4, m6, nat *Mangle, hybrid bool) []markContention {
	var out []markContention
	for _, fam := range []struct {
		ver  int
		snap *Mangle
	}{{4, m4}, {6, m6}} {
		if fam.snap == nil {
			continue
		}
		chains := append([]string{"OUTPUT"}, fam.snap.ReachableFromOutput()...)
		for _, c := range chains {
			if strings.HasPrefix(c, OwnChainPrefix) {
				continue
			}
			for _, rule := range fam.snap.Rules(c) {
				line := ruleLine(c, rule)
				where := Bin(fam.ver) + " mangle " + c
				for _, mask := range MarkMasks([][]string{rule}) {
					if mask != 0 {
						out = append(out, markContention{Family: fam.ver, Mask: mask, Mode: "写入", Where: where, Line: line})
					}
				}
				// Only IPv4 in hybrid mode hands the mark over to nat; a
				// foreign rule matching a packet mark there is a real overlap
				// of the same bit, a foreign rule elsewhere is not.
				if hybrid && fam.ver == 4 {
					for _, mask := range MarkMatchMasks([][]string{rule}) {
						if mask != 0 {
							out = append(out, markContention{Family: fam.ver, Mask: mask, Mode: "匹配", Where: where, Line: line})
						}
					}
				}
			}
		}
	}
	if !hybrid || nat == nil {
		return out
	}
	for _, c := range chainList(nat) {
		if strings.HasPrefix(c, OwnChainPrefix) {
			continue
		}
		for _, rule := range nat.Rules(c) {
			if natRuleIsOurs(lease, rule) {
				continue
			}
			line := ruleLine(c, rule)
			where := "iptables nat " + c
			for _, mask := range MarkMasks([][]string{rule}) {
				if mask != 0 {
					out = append(out, markContention{Family: 4, Mask: mask, Mode: "写入", Where: where, Line: line})
				}
			}
			for _, mask := range MarkMatchMasks([][]string{rule}) {
				if mask != 0 {
					out = append(out, markContention{Family: 4, Mask: mask, Mode: "匹配", Where: where, Line: line})
				}
			}
		}
	}
	return out
}

// leaseMarkContentions filters the contention list down to the rules that
// overlap the bit the lease uses, in the families the lease takes over.
func leaseMarkContentions(l *Lease, c markContention) bool {
	if l == nil {
		return false
	}
	if c.Family == 4 && !l.V4 {
		return false
	}
	if c.Family == 6 && !l.V6 {
		return false
	}
	bit := parseMarkValue(l.Mark)
	return bit != 0 && c.Mask&bit != 0
}

// markConflictDetail renders one mark overlap for the operator, naming the
// competing object.
func markConflictDetail(l *Lease, c markContention) string {
	return Bin(c.Family) + " 活动租约使用的 mark " + l.Mark + " 被外部规则" + c.Mode + "（" + c.Where + "）: " + c.Line
}

// checkExclusive verifies the coexistence of the active lease: the mark bit,
// the RPDB priority, the routing table and the hooks it uses must not be
// claimed by another module. Every finding is reported as a conflict with the
// offending object named, and the family is never reported healthy while one
// is present. Nothing is read twice: the caller's read set already holds the
// mangle snapshot, the RPDB entries and (in hybrid mode) the nat table.
func (m *Manager) checkExclusive(ctx context.Context, l *Lease, ver int, fs *FamilyStatus, rs *readSet, snap *Mangle) {
	conflict := func(msg string) {
		fs.Exclusive = false
		fs.Problem = firstProblem(fs.Problem, ProblemConflict)
		fs.Detail = append(fs.Detail, msg)
	}

	// 1. mark/mask. In hybrid mode the bit is the connmark handover, so the
	//    nat table is scanned as well: a foreign nat rule matching the bit
	//    competes with our redirect exactly like a foreign writer does.
	var m4, m6, nat *Mangle
	switch ver {
	case 4:
		m4 = snap
	case 6:
		m6 = snap
	}
	if ver == 4 && l.Hybrid {
		if n, nerr := rs.nat(ctx); nerr == nil {
			nat = n
		}
	}
	for _, c := range markContentions(l, m4, m6, nat, l.Hybrid) {
		if leaseMarkContentions(l, c) {
			conflict(markConflictDetail(l, c))
		}
	}

	// 2. RPDB: the priority and the routing table must stay ours, and no
	//    foreign rule may consume our mark bit. A rule that holds both our
	//    priority and our table but a different mark is damage of our own slot
	//    and is already reported by the RPDB check, not a coexistence conflict.
	if rules, err := rs.ipRules(ctx, ver); err == nil {
		bit := parseMarkValue(l.Mark)
		for _, r := range rules {
			if leaseOwnsRule(l, r) {
				continue
			}
			samePref := r.HasPref && r.Pref == l.Pref
			sameTable := r.Table != 0 && r.Table == l.Table
			if samePref && sameTable {
				continue
			}
			switch {
			case samePref:
				conflict(Bin(ver) + " 活动租约使用的 RPDB 优先级 " + strconv.Itoa(l.Pref) + " 被其它规则占用: " + r.Raw)
			case sameTable:
				conflict(Bin(ver) + " 活动租约使用的路由表 " + strconv.Itoa(l.Table) + " 被其它 RPDB 规则引用: " + r.Raw)
			case r.HasMark && bit != 0 && r.FWMask&bit != 0:
				conflict(Bin(ver) + " 活动租约使用的 fwmark " + l.Mark + " 被其它 RPDB 规则占用: " + r.Raw)
			}
		}
	}

	// 3. External rules: a foreign TPROXY into our transparent port competes
	//    with the entry rule, exactly like the preflight refuses to share it.
	onPort := "--on-port " + strconv.Itoa(TProxyPort)
	for _, chain := range chainList(snap) {
		if strings.HasPrefix(chain, OwnChainPrefix) {
			continue
		}
		for _, rule := range snap.Rules(chain) {
			if strings.Contains(strings.Join(rule, " "), onPort) {
				conflict(Bin(ver) + " 端口 " + strconv.Itoa(TProxyPort) + " 已被 " + chain + " 链的 TPROXY 规则占用: " + ruleLine(chain, rule))
			}
		}
	}

	// 3b. Tether: the share takeover chain must not be referenced from any
	//     chain NakedSB does not own. A foreign jump into NSB_TETHER would send
	//     that chain's traffic into the transparent port, which is a coexistence
	//     conflict on the tether object even when every rule we wrote is intact.
	//     The two hook chains we own entries in (PREROUTING and OUTPUT) are
	//     skipped here: their content is verified entry by entry by the hook
	//     check, which already reports a foreign jump into any of our chains.
	if tetherActive(l.Params(), ver) {
		chain := TetherChain(ver)
		for _, c := range chainList(snap) {
			if strings.HasPrefix(c, OwnChainPrefix) || c == "PREROUTING" || c == "OUTPUT" {
				continue
			}
			for _, rule := range snap.Rules(c) {
				if jumpTarget(rule) == chain {
					conflict(Bin(ver) + " " + c + " 存在对共享接管链 " + chain + " 的外部引用: " + ruleLine(c, rule))
				}
			}
		}
	}

	// 4. nat (IPv4 hybrid only): the redirect into our port must be the single
	//    object the lease owns — the OUTPUT hook itself is verified above, so
	//    only the other chains and a leftover NakedSB chain are checked here.
	if ver == 4 && l.Hybrid && nat != nil {
		for _, chain := range natResidue(nat, l) {
			conflict(Bin(ver) + " nat 表存在未知的自有链 " + chain)
		}
		for _, chain := range chainList(nat) {
			if strings.HasPrefix(chain, OwnChainPrefix) || chain == NatHookChain {
				continue
			}
			for _, rule := range nat.Rules(chain) {
				if !natRuleTargetsRedirectPort(rule) || natRuleIsOurs(l, rule) {
					continue
				}
				conflict(Bin(ver) + " nat " + chain + " 出现其它 REDIRECT 规则: " + ruleLine(chain, rule))
			}
		}
		// 4b. Tether nat: the same ownership rule as the mangle tether chain. A
		//     jump into NSB_TETHER_NAT from a nat chain we do not own would send
		//     that chain's TCP into the redirect port, which is a coexistence
		//     conflict even when every rule we wrote is intact. PREROUTING is
		//     skipped: its content is verified entry by entry above, which
		//     already reports a foreign jump into the chain.
		if tetherNatActive(l.Params()) {
			for _, c := range chainList(nat) {
				if strings.HasPrefix(c, OwnChainPrefix) || c == "PREROUTING" {
					continue
				}
				for _, rule := range nat.Rules(c) {
					if jumpTarget(rule) == ChainTetherNat {
						conflict(Bin(4) + " nat " + c + " 存在对共享接管 nat 链 " + ChainTetherNat + " 的外部引用: " + ruleLine(c, rule))
					}
				}
			}
		}
	}
}
