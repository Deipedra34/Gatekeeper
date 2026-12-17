package mirror

import (
	"sync"
	"sync/atomic"
	"time"

	"gatekeeper/internal/config"
)

// Reasons a Guard pauses mirroring.
const (
	PauseErrorRate = "error_rate"
	PauseDropRate  = "drop_rate"
)

// Guard is a route's auto_disable guard. It measures, over a fixed
// window, the share of mirrored requests that failed and the share of
// requests chosen for mirroring that were dropped because the queue was
// full; when either reaches its threshold (with at least min_requests in
// the window), it pauses the route's mirroring for the cooldown, after
// which mirroring resumes with a fresh window.
//
// A nil *Guard never pauses anything, so a route without auto_disable
// pays only a nil check.
type Guard struct {
	cfg      config.MirrorAutoDisable
	now      func() time.Time
	onChange func(paused bool, reason string)

	// pausedUntil is when the current pause ends, in unix nanoseconds; 0
	// when mirroring isn't paused. Read without the lock on every request.
	pausedUntil atomic.Int64

	mu          sync.Mutex
	windowStart time.Time
	queued      int
	dropped     int
	succeeded   int
	failed      int
}

// GuardOption customises a Guard.
type GuardOption func(*Guard)

// WithClock makes the guard read the time from now (tests).
func WithClock(now func() time.Time) GuardOption {
	return func(g *Guard) { g.now = now }
}

// NewGuard returns the guard for cfg, or nil when cfg is nil or not
// enabled. onChange, if non-nil, is called (without the guard's lock
// held) whenever mirroring is paused, with the reason, or resumes.
func NewGuard(cfg *config.MirrorAutoDisable, onChange func(paused bool, reason string), opts ...GuardOption) *Guard {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	g := &Guard{cfg: *cfg, now: time.Now, onChange: onChange}
	for _, opt := range opts {
		opt(g)
	}
	g.windowStart = g.now()
	return g
}

// Paused reports whether mirroring is paused right now. Once the
// cooldown is over, the first call to notice resumes mirroring.
func (g *Guard) Paused() bool {
	if g == nil {
		return false
	}
	until := g.pausedUntil.Load()
	if until == 0 {
		return false
	}
	now := g.now()
	if now.UnixNano() < until {
		return true
	}
	if g.pausedUntil.CompareAndSwap(until, 0) {
		g.mu.Lock()
		g.resetLocked(now)
		g.mu.Unlock()
		if g.onChange != nil {
			g.onChange(false, "")
		}
	}
	return false
}

// RecordQueued counts a request queued for mirroring.
func (g *Guard) RecordQueued() { g.record(func() { g.queued++ }) }

// RecordDropped counts a request chosen for mirroring but dropped
// because the queue was full.
func (g *Guard) RecordDropped() { g.record(func() { g.dropped++ }) }

// RecordResult counts a mirrored request's outcome: failed is an error,
// a timeout, or a 5xx.
func (g *Guard) RecordResult(failed bool) {
	g.record(func() {
		if failed {
			g.failed++
		} else {
			g.succeeded++
		}
	})
}

func (g *Guard) record(count func()) {
	if g == nil || g.pausedUntil.Load() != 0 {
		return
	}
	now := g.now()
	g.mu.Lock()
	if now.Sub(g.windowStart) >= g.cfg.Window.Duration {
		g.resetLocked(now)
	}
	count()
	reason := g.tripLocked()
	if reason != "" {
		g.pausedUntil.Store(now.Add(g.cfg.Cooldown.Duration).UnixNano())
		g.resetLocked(now)
	}
	g.mu.Unlock()
	if reason != "" && g.onChange != nil {
		g.onChange(true, reason)
	}
}

// tripLocked returns why the window's rates call for a pause, or "".
func (g *Guard) tripLocked() string {
	min := g.cfg.MinRequests
	if results := g.succeeded + g.failed; results >= min &&
		float64(g.failed)*100 >= g.cfg.ErrorRatePercent*float64(results) {
		return PauseErrorRate
	}
	if chosen := g.queued + g.dropped; chosen >= min &&
		float64(g.dropped)*100 >= g.cfg.DropRatePercent*float64(chosen) {
		return PauseDropRate
	}
	return ""
}

func (g *Guard) resetLocked(now time.Time) {
	g.windowStart = now
	g.queued, g.dropped, g.succeeded, g.failed = 0, 0, 0, 0
}
