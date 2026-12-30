package store

import (
	"context"
	"errors"
	"log"
	"sync/atomic"
	"time"
)

// FallbackStore wraps a primary store (in practice, Redis) with a
// secondary store (always in-memory) so a primary outage costs you
// rate-limiting accuracy, not the whole gateway. Every operation tries the
// primary first; if that fails, it logs a warning, falls back to the
// secondary for that one call, and marks the primary unhealthy so later
// calls skip straight to the secondary — until a background health check
// confirms the primary is back.
type FallbackStore struct {
	primary   Store
	secondary Store
	logger    *log.Logger

	healthy atomic.Bool

	checkInterval time.Duration
	stopCh        chan struct{}
}

// NewFallbackStore creates a FallbackStore and starts its background
// health checker, which pings primary every checkInterval to detect
// recovery after a failover.
func NewFallbackStore(primary, secondary Store, checkInterval time.Duration, logger *log.Logger) *FallbackStore {
	fs := &FallbackStore{
		primary:       primary,
		secondary:     secondary,
		logger:        logger,
		checkInterval: checkInterval,
		stopCh:        make(chan struct{}),
	}
	fs.healthy.Store(true)
	go fs.healthLoop()
	return fs
}

func (fs *FallbackStore) healthLoop() {
	ticker := time.NewTicker(fs.checkInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			fs.checkHealth()
		case <-fs.stopCh:
			return
		}
	}
}

func (fs *FallbackStore) checkHealth() {
	ctx, cancel := context.WithTimeout(context.Background(), fs.checkInterval)
	defer cancel()

	err := fs.primary.Ping(ctx)
	if err == nil {
		if fs.healthy.CompareAndSwap(false, true) {
			fs.logger.Printf("store: primary backend recovered, resuming use of it")
		}
		return
	}
	fs.markUnhealthy(err)
}

// markUnhealthy flips the store to secondary-only mode. It only prints on
// the true->false transition, so you get one log line per outage instead
// of one per failed request.
func (fs *FallbackStore) markUnhealthy(err error) {
	if fs.healthy.CompareAndSwap(true, false) {
		fs.logger.Printf("store: WARNING: primary backend unreachable (%v); falling back to in-memory rate limiting", err)
	}
}

// Increment implements Store.
func (fs *FallbackStore) Increment(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	if fs.healthy.Load() {
		v, err := fs.primary.Increment(ctx, key, ttl)
		if err == nil {
			return v, nil
		}
		fs.markUnhealthy(err)
	}
	return fs.secondary.Increment(ctx, key, ttl)
}

// Load implements Store.
func (fs *FallbackStore) Load(ctx context.Context, key string) ([]byte, error) {
	if fs.healthy.Load() {
		v, err := fs.primary.Load(ctx, key)
		if err == nil || err == ErrNotFound {
			return v, err
		}
		fs.markUnhealthy(err)
	}
	return fs.secondary.Load(ctx, key)
}

// CompareAndSwap implements Store.
func (fs *FallbackStore) CompareAndSwap(ctx context.Context, key string, oldVal, newVal []byte, ttl time.Duration) (bool, error) {
	if fs.healthy.Load() {
		ok, err := fs.primary.CompareAndSwap(ctx, key, oldVal, newVal, ttl)
		if err == nil {
			return ok, nil
		}
		fs.markUnhealthy(err)
	}
	return fs.secondary.CompareAndSwap(ctx, key, oldVal, newVal, ttl)
}

// Delete implements Store. The key is removed from the secondary too, so
// state written there during an outage can't resurface the next time
// the store falls back.
func (fs *FallbackStore) Delete(ctx context.Context, key string) error {
	if fs.healthy.Load() {
		if err := fs.primary.Delete(ctx, key); err != nil {
			fs.markUnhealthy(err)
		}
	}
	return fs.secondary.Delete(ctx, key)
}

// Ping implements Store, reporting on whichever backend is currently
// active.
func (fs *FallbackStore) Ping(ctx context.Context) error {
	if fs.healthy.Load() {
		return fs.primary.Ping(ctx)
	}
	return fs.secondary.Ping(ctx)
}

// Close implements Store, releasing both the primary and secondary
// backends and stopping the health-check loop.
func (fs *FallbackStore) Close() error {
	close(fs.stopCh)
	primaryErr := fs.primary.Close()
	secondaryErr := fs.secondary.Close()
	if primaryErr != nil {
		return primaryErr
	}
	return secondaryErr
}

// countersOf returns s's quota counters, if it keeps any.
func (fs *FallbackStore) countersOf(s Store) (Counters, bool) {
	c, ok := s.(Counters)
	return c, ok
}

// AddCounters implements Counters. Like every other operation, it goes
// to the primary while that's healthy and falls back to the in-memory
// secondary when the primary fails, so an outage costs quota accuracy
// (each instance counts on its own until Redis is back), not requests.
func (fs *FallbackStore) AddCounters(ctx context.Context, keys []string, n int64, expireAt []time.Time) ([]int64, error) {
	if fs.healthy.Load() {
		if c, ok := fs.countersOf(fs.primary); ok {
			v, err := c.AddCounters(ctx, keys, n, expireAt)
			if err == nil {
				return v, nil
			}
			fs.markUnhealthy(err)
		}
	}
	c, ok := fs.countersOf(fs.secondary)
	if !ok {
		return nil, errNoCounters
	}
	return c.AddCounters(ctx, keys, n, expireAt)
}

// LoadCounters implements Counters.
func (fs *FallbackStore) LoadCounters(ctx context.Context, keys []string) ([]int64, error) {
	if fs.healthy.Load() {
		if c, ok := fs.countersOf(fs.primary); ok {
			v, err := c.LoadCounters(ctx, keys)
			if err == nil {
				return v, nil
			}
			fs.markUnhealthy(err)
		}
	}
	c, ok := fs.countersOf(fs.secondary)
	if !ok {
		return nil, errNoCounters
	}
	return c.LoadCounters(ctx, keys)
}

// ScanKeys implements Counters, on whichever backend is in use.
func (fs *FallbackStore) ScanKeys(ctx context.Context, prefix string) ([]string, error) {
	if fs.healthy.Load() {
		if c, ok := fs.countersOf(fs.primary); ok {
			v, err := c.ScanKeys(ctx, prefix)
			if err == nil {
				return v, nil
			}
			fs.markUnhealthy(err)
		}
	}
	c, ok := fs.countersOf(fs.secondary)
	if !ok {
		return nil, errNoCounters
	}
	return c.ScanKeys(ctx, prefix)
}

var errNoCounters = errors.New("store: backend keeps no quota counters")

// Primary returns the store fs wraps, for data that must not be answered
// from the in-memory fallback: a record that's only missing there because
// the primary is down would look like one that doesn't exist.
func (fs *FallbackStore) Primary() Store { return fs.primary }
