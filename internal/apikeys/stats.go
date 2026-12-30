package apikeys

import (
	"context"
	"time"

	"gatekeeper/internal/metrics"
)

const (
	// statsInterval is how often keys are counted for /metrics, besides
	// after every change.
	statsInterval = 30 * time.Second
	// defaultExpirySoon is what counts as expiring soon in /metrics
	// without expiry_warning.
	defaultExpirySoon = 7 * 24 * time.Hour
)

// countKeys works out the key gauges. While the store can't be read, the
// last counts stand.
func (s *Service) countKeys(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, flushTimeout)
	defer cancel()
	keys, err := s.store.List(ctx)
	if err != nil {
		return
	}
	soon := s.cfg.ExpiryWarning.Duration
	if soon == 0 {
		soon = defaultExpirySoon
	}
	now := s.now()
	st := metrics.ManagedKeys{ActiveByTier: map[string]int{}}
	for _, k := range keys {
		if k.EffectiveStatus(now) != StatusActive {
			continue
		}
		st.ActiveByTier[k.Tier]++
		if k.ExpiresAt != nil && k.ExpiresAt.Sub(now) <= soon {
			st.ExpiringSoon++
		}
	}
	s.stats.Store(&st)
}

// Stats returns the latest key counts; ok is false before the first.
func (s *Service) Stats() (st metrics.ManagedKeys, ok bool) {
	if p := s.stats.Load(); p != nil {
		return *p, true
	}
	return st, false
}
