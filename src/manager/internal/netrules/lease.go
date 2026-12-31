package netrules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"nakedsb.local/manager/internal/store"
)

// LeaseVersion is the only accepted ownership journal version.
const LeaseVersion = 1

// LeaseModel is the rule-layout model stamped on every lease this version
// writes. Model 2 is the per-UID dispatch chain (NSB_UID) used for uid scope;
// a uid-scope lease without that stamp was written by the older r3 layout, in
// which all managed UIDs were negated inside a single NSB_OUT rule. That layout
// is not compatible with this version: it is never rebuilt and never cleaned
// automatically, the user has to stop the takeover with the old version first.
const LeaseModel = 2

// Lease states.
const (
	LeaseCommitting = "committing"
	LeaseActive     = "active"
	LeasePartial    = "partial"
)

// natLeaseKey is the ownership item of the single nat object hybrid mode owns
// (the IPv4 OUTPUT REDIRECT hook).
const natLeaseKey = "4NAT"

// tetherLeaseKey is the ownership item of the tether takeover of one family:
// its chain (NSB_TETHER / NSB_TETHER6) together with the PREROUTING entries
// that jump into it. One key per family, like every other owned object.
func tetherLeaseKey(ver int) string { return strconv.Itoa(ver) + "TETHER" }

// tetherNatLeaseKey is the ownership item of the IPv4 hybrid tether nat object:
// its chain (NSB_TETHER_NAT) together with the nat PREROUTING entries that jump
// into it. It exists only in IPv4 hybrid mode, so it has no IPv6 counterpart.
const tetherNatLeaseKey = "4TETHERNAT"

// leaseKeys is the closed set of ownership items. Only these keys may appear in
// a lease; anything else makes the lease unparsable.
// Hook keys are per rule: OUTPUT tcp and OUTPUT udp are inserted separately and
// must be journalled separately, otherwise a failure on the second insert would
// leave the first one unrecorded and un-rollbackable.
var leaseKeys = map[string]bool{
	"4OUT": true, "4PRE": true, "4UID": true, "4OUTTCP": true, "4OUTUDP": true, "4PREHOOK": true, "4RULE": true, "4ROUTE": true, "4NAT": true,
	"4TETHER": true, "4TETHERNAT": true,
	"6OUT": true, "6PRE": true, "6UID": true, "6OUTTCP": true, "6OUTUDP": true, "6PREHOOK": true, "6RULE": true, "6ROUTE": true,
	"6TETHER": true,
}

// Lease is the ownership journal of one applied data plane instance: every
// object the manager created is listed with its parameters, and the whole
// document is checksummed. Rollback deletes only what is listed here.
type Lease struct {
	Version int `json:"version"`
	// Model is the rule-layout model the lease was committed with. It is
	// omitted when unset, so a lease written by an older release keeps its
	// original checksum and stays readable: that is exactly how the legacy
	// uid layout is recognised instead of being guessed from chain content.
	Model int      `json:"model,omitempty"`
	State string   `json:"state"`
	Mark  string   `json:"mark"`
	Table int      `json:"table"`
	Pref  int      `json:"pref"`
	Port  int      `json:"port"`
	V4    bool     `json:"v4"`
	V6    bool     `json:"v6"`
	Scope Scope    `json:"scope"`
	LAN4  []string `json:"lan4,omitempty"`
	LAN6  []string `json:"lan6,omitempty"`
	// Hybrid records the data plane mode of this instance: IPv4 TCP redirect
	// (nat OUTPUT REDIRECT to 127.0.0.1:7892, matched on the connmark) with
	// IPv4 UDP and all IPv6 traffic on TPROXY 7893. It is omitted when false,
	// so a lease written by the classic mode keeps its exact payload and
	// checksum and stays readable, and the mode is always read back from the
	// lease instead of being guessed from the live rules.
	Hybrid bool `json:"hybrid,omitempty"`
	// Tether records that the hotspot / USB share takeover was part of this
	// instance, together with the shared interfaces it was installed for. Both
	// fields are omitted when unset (and the interface list is omitted when
	// empty), so a lease written before they existed keeps its exact payload and
	// checksum and stays readable. With tether enabled but no interface detected
	// the record is Tether=true and an empty list: nothing was created, and
	// nothing has to be removed.
	Tether       bool     `json:"tether,omitempty"`
	TetherIfaces []string `json:"tether_ifaces,omitempty"`
	// CoreStartTicks is the start time (field 22 of /proc/<pid>/stat) of the
	// core process that was verified when the lease was committed. It is the
	// identity that listener ownership is checked against, so a recycled pid
	// can never be mistaken for the core.
	CoreStartTicks uint64   `json:"core_start_ticks,omitempty"`
	Owned          []string `json:"owned"`
	CreatedAt      int64    `json:"created_at"`
	Checksum       string   `json:"checksum,omitempty"`
}

// Params converts the lease into rule generation parameters.
func (l *Lease) Params() Params {
	p := Params{Mark: l.Mark, Table: l.Table, Pref: l.Pref, Port: l.Port, V4: l.V4, V6: l.V6, Scope: l.Scope, LAN4: l.LAN4, LAN6: l.LAN6, Hybrid: l.Hybrid,
		Tether: l.Tether, TetherIfaces: append([]string(nil), l.TetherIfaces...)}
	// The detection is family agnostic, so the IPv6 chain is derived from the
	// same interface list.
	p.TetherIfaces6 = p.TetherIfaces
	if p.Port == 0 {
		p.Port = TProxyPort
	}
	return p
}

// IsLegacyUID reports whether the lease was committed by the old uid layout
// (all managed UIDs negated in one NSB_OUT rule, no per-UID dispatch chain).
// Such a lease is readable so that Status and the operator can see it, but this
// version neither rebuilds it nor tears it down: the old layout has no NSB_UID
// chain to own, and its NSB_OUT content does not match this model, so touching
// it would mean deleting rules whose ownership cannot be proven.
func (l *Lease) IsLegacyUID() bool {
	return l != nil && l.Scope.Kind == ScopeUID && l.Model < LeaseModel
}

// Owns reports whether an item is currently proven to be ours.
func (l *Lease) Owns(key string) bool {
	for _, k := range l.Owned {
		if k == key {
			return true
		}
	}
	return false
}

// Own adds an ownership item (idempotent, sorted).
func (l *Lease) Own(key string) {
	if !leaseKeys[key] {
		return
	}
	if l.Owns(key) {
		return
	}
	l.Owned = append(l.Owned, key)
	sortStrings(l.Owned)
}

// Forget drops an ownership item after it was verified gone.
func (l *Lease) Forget(key string) {
	kept := l.Owned[:0]
	for _, k := range l.Owned {
		if k != key {
			kept = append(kept, k)
		}
	}
	l.Owned = kept
}

func (l *Lease) payload() ([]byte, error) {
	c := *l
	c.Checksum = ""
	return json.Marshal(c)
}

// Sign recomputes the checksum.
func (l *Lease) Sign() error {
	body, err := l.payload()
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	l.Checksum = hex.EncodeToString(sum[:])
	return nil
}

// Validate checks every field of a lease.
func (l *Lease) Validate() error {
	if l.Version != LeaseVersion {
		return fmt.Errorf("租约版本 %d 不受支持", l.Version)
	}
	switch l.State {
	case LeaseCommitting, LeaseActive, LeasePartial:
	default:
		return fmt.Errorf("租约状态 %q 非法", l.State)
	}
	if l.Model != 0 && l.Model != LeaseModel {
		return fmt.Errorf("租约规则模型 %d 不受支持", l.Model)
	}
	found := false
	for _, c := range MarkCandidates {
		if c == l.Mark {
			found = true
		}
	}
	if !found {
		return errors.New("租约 mark 不在候选集合内")
	}
	validTable := false
	for _, t := range TableCandidates {
		if t == l.Table {
			validTable = true
		}
	}
	if !validTable {
		return errors.New("租约路由表不在候选集合内")
	}
	if l.Pref < PrefMin || l.Pref > PrefMax {
		return errors.New("租约 RPDB 优先级越界")
	}
	if l.Port != TProxyPort {
		return errors.New("租约端口非法")
	}
	switch l.Scope.Kind {
	case ScopeAll:
	case ScopeUID, ScopeExclude:
		if len(l.Scope.UIDs) == 0 {
			return errors.New("租约 UID 范围为空")
		}
		for _, u := range l.Scope.UIDs {
			if u <= 0 {
				return errors.New("租约 UID 非法")
			}
		}
	default:
		return errors.New("租约范围非法")
	}
	if !l.Tether && len(l.TetherIfaces) > 0 {
		return errors.New("租约未声明共享接管却记录了共享接口")
	}
	for _, iface := range l.TetherIfaces {
		if !validIfaceName(iface) {
			return fmt.Errorf("租约共享接口名非法: %q", iface)
		}
	}
	for _, k := range l.Owned {
		if !leaseKeys[k] {
			return fmt.Errorf("租约包含未知所有权项 %q", k)
		}
		// Ownership must be consistent with the families the lease claims to
		// cover: an item of a family the lease does not declare is unknown
		// ownership, and unknown ownership is never deleted.
		if strings.HasPrefix(k, "6") && !l.V6 {
			return fmt.Errorf("租约声明未启用 IPv6 却记录了所有权项 %q", k)
		}
		if strings.HasPrefix(k, "4") && !l.V4 {
			return fmt.Errorf("租约声明未启用 IPv4 却记录了所有权项 %q", k)
		}
		// The dispatch chain exists in both uid-shaped scopes: uid (only the
		// listed apps) and exclude (every app except the listed ones). In every
		// other scope a recorded NSB_UID ownership would be unprovable.
		if (k == "4UID" || k == "6UID") && !ManagedUIDs(l.Params()) {
			return fmt.Errorf("租约范围不是分应用或排除模式却记录了 %s 所有权", ChainUID)
		}
		// The tether chain is only ever created when tether takeover was
		// enabled and at least one shared interface was detected: its rules are
		// derived from the lease, so a lease without that record cannot own it.
		if k == tetherLeaseKey(4) || k == tetherLeaseKey(6) {
			if !l.Tether {
				return fmt.Errorf("租约未声明共享接管却记录了所有权项 %q", k)
			}
			if len(l.TetherIfaces) == 0 {
				return fmt.Errorf("租约记录了共享接管所有权项 %q 却没有共享接口", k)
			}
		}
		// The nat hook belongs to hybrid mode and to IPv4 only: a lease that
		// owns it in another mode cannot be honoured, and its ownership cannot
		// be proven, so it is refused instead of guessed.
		if k == natLeaseKey && !l.Hybrid {
			return fmt.Errorf("租约未声明混合模式却记录了 nat 所有权项 %q", k)
		}
		// The tether nat chain and its nat PREROUTING entries exist in IPv4
		// hybrid mode only, and their rules are derived from the recorded
		// interface list and LAN subnets: a lease that cannot derive them cannot
		// prove ownership of that chain either.
		if k == tetherNatLeaseKey {
			if !l.Hybrid {
				return fmt.Errorf("租约未声明混合模式却记录了共享接管 nat 所有权项 %q", k)
			}
			if !l.Tether {
				return fmt.Errorf("租约未声明共享接管却记录了 nat 所有权项 %q", k)
			}
			if len(l.TetherIfaces) == 0 {
				return fmt.Errorf("租约记录了共享接管 nat 所有权项 %q 却没有共享接口", k)
			}
		}
	}
	// Hybrid mode needs IPv4: the redirect path exists for IPv4 TCP only, so an
	// IPv6-only hybrid lease could never be installed or verified.
	if l.Hybrid && !l.V4 {
		return errors.New("租约声明混合模式但未启用 IPv4")
	}

	if l.State == LeaseActive && len(l.Owned) == 0 {
		return errors.New("活动租约没有任何所有权项")
	}
	body, err := l.payload()
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != l.Checksum {
		return errors.New("租约校验和不匹配")
	}
	return nil
}

// Save writes the lease atomically after signing it.
func (l *Lease) Save(path string) error {
	if l.CreatedAt == 0 {
		l.CreatedAt = time.Now().Unix()
	}
	if err := l.Sign(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(path, append(data, '\n'), 0o600)
}

// LoadLease reads and validates the lease. A missing file returns (nil, nil).
// An unparsable or unverifiable lease returns an error: the caller must not
// guess ownership.
func LoadLease(path string) (*Lease, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var l Lease
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, errors.New("租约不是合法 JSON")
	}
	if err := l.Validate(); err != nil {
		return nil, err
	}
	return &l, nil
}

// RemoveLease deletes the lease file.
func RemoveLease(path string) error {
	err := os.Remove(path)
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}

// Describe renders a short human-readable summary (no secrets involved).
func (l *Lease) Describe() string {
	mode := "tproxy"
	if l.Hybrid {
		mode = "hybrid"
	}
	desc := "state=" + l.State + " model=" + strconv.Itoa(l.Model) + " mode=" + mode + " scope=" + l.Scope.String() +
		" mark=" + l.Mark + " table=" + strconv.Itoa(l.Table) + " pref=" + strconv.Itoa(l.Pref)
	if l.Tether {
		desc += " tether=on[" + strings.Join(l.TetherIfaces, ",") + "]"
	}
	return desc + " owned=" + strings.Join(l.Owned, ",")
}
