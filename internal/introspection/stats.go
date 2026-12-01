package introspection

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Stats counts what the introspector did, for the admin API. The
// gateway keeps one for its whole life and hands it to every
// introspector it builds, so counts survive reloads.
type Stats struct {
	callsActive, callsInactive, callsError atomic.Uint64
	hits, negativeHits, misses, stale      atomic.Uint64
	rateLimited, breakerRefused            atomic.Uint64

	mu          sync.Mutex
	lastSuccess time.Time
	lastError   time.Time
	lastErrMsg  string
}

// NewStats returns zeroed stats.
func NewStats() *Stats { return &Stats{} }

func (s *Stats) lookup(source string) {
	switch source {
	case SourceCache:
		s.hits.Add(1)
	case SourceNegativeCache:
		s.negativeHits.Add(1)
	case SourceEndpoint:
		s.misses.Add(1)
	case SourceStale:
		s.stale.Add(1)
	}
}

// call records a call's result: r on success, err (which wraps
// ErrUnavailable and holds only the gateway's own description of the
// failure, never the token) otherwise.
func (s *Stats) call(r *Response, err error, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case err != nil:
		s.callsError.Add(1)
		s.lastError = at
		s.lastErrMsg = strings.TrimPrefix(err.Error(), ErrUnavailable.Error()+": ")
	case r.Active:
		s.callsActive.Add(1)
		s.lastSuccess = at
	default:
		s.callsInactive.Add(1)
		s.lastSuccess = at
	}
}

// StatsSnapshot is the stats at one moment.
type StatsSnapshot struct {
	Calls struct {
		Active   uint64 `json:"active"`
		Inactive uint64 `json:"inactive"`
		Error    uint64 `json:"error"`
	} `json:"calls"`
	Cache struct {
		Hit         uint64 `json:"hit"`
		NegativeHit uint64 `json:"negative_hit"`
		Miss        uint64 `json:"miss"`
		Stale       uint64 `json:"stale"`
		// HitRatio is hits (both kinds) over every lookup; 0 before any.
		HitRatio float64 `json:"hit_ratio"`
	} `json:"cache"`
	RateLimited    uint64     `json:"rate_limited"`
	BreakerRefused uint64     `json:"circuit_breaker_refused"`
	LastSuccessAt  *time.Time `json:"last_success_at"`
	LastErrorAt    *time.Time `json:"last_error_at"`
	LastError      string     `json:"last_error,omitempty"`
}

// Snapshot returns the counts.
func (s *Stats) Snapshot() StatsSnapshot {
	var out StatsSnapshot
	out.Calls.Active, out.Calls.Inactive, out.Calls.Error = s.callsActive.Load(), s.callsInactive.Load(), s.callsError.Load()
	out.Cache.Hit, out.Cache.NegativeHit = s.hits.Load(), s.negativeHits.Load()
	out.Cache.Miss, out.Cache.Stale = s.misses.Load(), s.stale.Load()
	if total := out.Cache.Hit + out.Cache.NegativeHit + out.Cache.Miss + out.Cache.Stale; total > 0 {
		out.Cache.HitRatio = float64(out.Cache.Hit+out.Cache.NegativeHit) / float64(total)
	}
	out.RateLimited, out.BreakerRefused = s.rateLimited.Load(), s.breakerRefused.Load()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.lastSuccess.IsZero() {
		t := s.lastSuccess.UTC()
		out.LastSuccessAt = &t
	}
	if !s.lastError.IsZero() {
		t := s.lastError.UTC()
		out.LastErrorAt = &t
		out.LastError = s.lastErrMsg
	}
	return out
}
