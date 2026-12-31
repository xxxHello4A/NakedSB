package events

import "time"

// Scheduler owns the daemon's single one-shot timer. It is armed only when a
// backoff, debounce or daily update deadline is in the future and is stopped
// otherwise, so an idle service never wakes up on its own.
type Scheduler struct {
	timer *time.Timer
	c     <-chan time.Time
	set   bool
}

// NewScheduler returns a disabled scheduler.
func NewScheduler() *Scheduler { return &Scheduler{} }

// C returns the channel that fires once when the current deadline is reached.
func (s *Scheduler) C() <-chan time.Time { return s.c }

// Set arms the timer for the earliest deadline, or disables it for zero.
func (s *Scheduler) Set(deadline time.Time) {
	if deadline.IsZero() {
		s.Stop()
		return
	}
	d := time.Until(deadline)
	if d < 0 {
		d = 0
	}
	if s.timer == nil {
		s.timer = time.NewTimer(d)
	} else {
		if !s.timer.Stop() {
			select {
			case <-s.timer.C:
			default:
			}
		}
		s.timer.Reset(d)
	}
	s.c = s.timer.C
	s.set = true
}

// Stop disables the timer.
func (s *Scheduler) Stop() {
	if s.timer != nil {
		if !s.timer.Stop() {
			select {
			case <-s.timer.C:
			default:
			}
		}
	}
	s.c = nil
	s.set = false
}

// Armed reports whether a deadline is pending.
func (s *Scheduler) Armed() bool { return s.set }

// Earliest returns the earliest non-zero deadline (zero when none).
func Earliest(candidates ...time.Time) time.Time {
	var best time.Time
	for _, c := range candidates {
		if c.IsZero() {
			continue
		}
		if best.IsZero() || c.Before(best) {
			best = c
		}
	}
	return best
}
