// Package events implements the three NakedSB event sources: NETLINK_ROUTE
// (link/addr/route/rule with filtering and 350ms debounce / 2s storm cap),
// inotify on the module directory (disable/remove/update only) and a single
// one-shot timer for backoff, debounce and the optional daily update.
package events

import (
	"sort"
	"time"
)

// Debounce and storm-cap defaults from the architecture contract.
const (
	DefaultDebounce = 350 * time.Millisecond
	DefaultMaxDelay = 2 * time.Second
)

// Event is a coalesced network change notification. Overflow means messages may
// have been missed (ENOBUFS/OVERRUN/a lost subscription), so the whole network
// state must be re-read once.
type Event struct {
	Kinds    []string  `json:"kinds"`
	Overflow bool      `json:"overflow"`
	At       time.Time `json:"at"`
	// State is the watcher state when the event was produced (up|limited|failed).
	State string `json:"state,omitempty"`
	// Err carries the read/reopen failure behind a lost subscription.
	Err string `json:"err,omitempty"`
}

// Coalescer merges bursts of netlink messages into one wake-up. It is pure
// logic (no clock, no I/O) so it can be unit tested deterministically.
type Coalescer struct {
	Debounce time.Duration
	MaxDelay time.Duration

	kinds    map[string]bool
	first    time.Time
	last     time.Time
	overflow bool
	active   bool
}

// NewCoalescer returns a coalescer with the contract defaults.
func NewCoalescer() *Coalescer {
	return &Coalescer{Debounce: DefaultDebounce, MaxDelay: DefaultMaxDelay, kinds: map[string]bool{}}
}

// Add records one relevant message. fire is true when the caller must emit an
// event immediately because the storm cap has been reached.
func (c *Coalescer) Add(kind string, now time.Time, overflow bool) bool {
	if overflow {
		c.overflow = true
	} else if kind != "" {
		c.kinds[kind] = true
	}
	if !c.active {
		c.active = true
		c.first = now
	}
	c.last = now
	if c.MaxDelay > 0 && now.Sub(c.first) >= c.MaxDelay {
		return true
	}
	return false
}

// Pending reports whether an event is waiting to be emitted.
func (c *Coalescer) Pending() bool { return c.active }

// Deadline returns the next wake-up instant for the pending event.
func (c *Coalescer) Deadline() (time.Time, bool) {
	if !c.active {
		return time.Time{}, false
	}
	d := c.last.Add(c.Debounce)
	if c.MaxDelay > 0 {
		cap := c.first.Add(c.MaxDelay)
		if cap.Before(d) {
			d = cap
		}
	}
	return d, true
}

// Drain returns the coalesced event and resets the state.
func (c *Coalescer) Drain() Event {
	kinds := make([]string, 0, len(c.kinds))
	for k := range c.kinds {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	ev := Event{Kinds: kinds, Overflow: c.overflow, At: c.last}
	c.kinds = map[string]bool{}
	c.overflow = false
	c.active = false
	c.first = time.Time{}
	c.last = time.Time{}
	return ev
}
