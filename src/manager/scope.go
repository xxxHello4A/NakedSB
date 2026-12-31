// Scope and tether intent handling shared by the daemon, the offline path and
// the status document.
//
// The persisted intent has four scope kinds: off, all, uid (take over the listed
// apps) and exclude (take over everything except the listed apps). The UID list
// of both list kinds is cleaned the same way - positive, de-duplicated, sorted -
// so two equivalent intents always serialize identically.
package main

import (
	"sort"

	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

// Scope names as they appear in state.json, the CLI and the status document.
const (
	scopeOffName     = "off"
	scopeAllName     = "all"
	scopeUIDName     = "uid"
	scopeExcludeName = "exclude"
)

// normalizeUIDList keeps positive, de-duplicated, sorted UIDs.
func normalizeUIDList(uids []int) []int {
	if len(uids) == 0 {
		return nil
	}
	seen := make(map[int]bool, len(uids))
	out := make([]int, 0, len(uids))
	for _, u := range uids {
		if u <= 0 || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Ints(out)
	return out
}

// excludeScope builds the normalized exclusion scope. Excluding nothing is the
// same as taking over everything, exactly like the state normalization.
func excludeScope(uids []int) netrules.Scope {
	return netrules.NormalizeScope(netrules.Scope{Kind: netrules.ScopeExclude, UIDs: uids})
}

// scopeHasUIDList reports whether the scope kind carries a UID list (managed or
// excluded), which is what needs package admission and takeover revalidation.
func scopeHasUIDList(k netrules.ScopeKind) bool {
	return k == netrules.ScopeUID || k == netrules.ScopeExclude
}

// desiredScope maps the persisted intent onto the data plane scope.
func desiredScope(d store.Desired) netrules.Scope {
	switch d.Scope {
	case scopeAllName:
		return netrules.Scope{Kind: netrules.ScopeAll}
	case scopeUIDName:
		return netrules.NormalizeScope(netrules.Scope{Kind: netrules.ScopeUID, UIDs: d.UIDs})
	case scopeExcludeName:
		return excludeScope(d.UIDs)
	}
	return netrules.Scope{Kind: netrules.ScopeOff}
}

// scopeKindName renders a data plane scope kind for CLI output.
func scopeKindName(k netrules.ScopeKind) string {
	switch k {
	case netrules.ScopeAll:
		return scopeAllName
	case netrules.ScopeUID:
		return scopeUIDName
	case netrules.ScopeExclude:
		return scopeExcludeName
	}
	return scopeOffName
}

// desiredScopeString renders the scope a verified takeover must report for the
// given intent, in the data plane's own notation ("all", "uid:1,2",
// "exclude:1,2"). An intent without a takeover ("off") has no expected scope.
func desiredScopeString(desired store.Desired) string {
	s := desiredScope(desired)
	if s.Kind == netrules.ScopeOff {
		return ""
	}
	return s.String()
}

// tetherLine renders the desired tether switch for CLI output.
func tetherLine(on bool) string {
	if on {
		return "tether=true\n"
	}
	return "tether=false\n"
}
