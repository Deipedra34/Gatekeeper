package quota

import (
	"context"
	"net/http"
	"sync/atomic"
	"time"
)

// commitTimeout bounds counting a request once it's done. The client may
// be gone by then, so the request's own context isn't used.
const commitTimeout = 2 * time.Second

// Usage follows one request from its check to its settlement: the proxy
// marks what happened to it along the way, and Settle decides from that
// whether it counts.
type Usage struct {
	engine   *Engine
	decision *Decision

	sent     atomic.Bool
	cacheHit atomic.Bool
	settled  atomic.Bool
}

// Track starts following the request d was decided for.
func (e *Engine) Track(d *Decision) *Usage {
	return &Usage{engine: e, decision: d}
}

// Decision is the check's verdict.
func (u *Usage) Decision() *Decision { return u.decision }

type usageKey struct{}

// WithUsage attaches u to ctx, for the proxy stages after the check.
func WithUsage(ctx context.Context, u *Usage) context.Context {
	return context.WithValue(ctx, usageKey{}, u)
}

// UsageFrom returns the Usage attached to ctx, or nil.
func UsageFrom(ctx context.Context) *Usage {
	u, _ := ctx.Value(usageKey{}).(*Usage)
	return u
}

// MarkSent records that the request carrying ctx is being sent to a
// backend: an attempt passed the circuit breaker and wasn't answered by
// an injected fault. Called once per attempt; retries change nothing.
// A mirrored copy never carries the original's context, so it can't
// mark it.
func MarkSent(ctx context.Context) {
	if u := UsageFrom(ctx); u != nil {
		u.sent.Store(true)
	}
}

// MarkCacheHit records that the request carrying ctx was answered from
// the response cache.
func MarkCacheHit(ctx context.Context) {
	if u := UsageFrom(ctx); u != nil {
		u.cacheHit.Store(true)
	}
}

// Counts reports whether the request, answered with status, uses quota:
//
//   - answered from the cache: when quotas.count_cache_hits is on (the
//     default);
//   - never sent to a backend (refused by the gateway, a fault injected
//     in the backend's place, an open circuit breaker): never;
//   - answered by a backend with a status below 500: always;
//   - failed (a 5xx, or no answer): when quotas.count_failed_requests is
//     on, which it isn't by default.
//
// The status is the one the client got, after any retries, so a retried
// request is judged once, by how it finally went.
func (u *Usage) Counts(status int) bool {
	switch {
	case u.cacheHit.Load():
		return u.engine.cfg.CountsCacheHits()
	case !u.sent.Load():
		return false
	case status == 0 || status >= http.StatusInternalServerError:
		return u.engine.cfg.CountFailedRequests
	}
	return true
}

// Settle counts the request, if it Counts with status, and reports
// whether it did. Only the first call does anything, so a WebSocket
// handshake settled at its 101 isn't counted again when its connection
// ends.
func (u *Usage) Settle(ctx context.Context, status int) (bool, error) {
	if !u.settled.CompareAndSwap(false, true) || !u.Counts(status) {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
	defer cancel()
	if err := u.engine.Commit(ctx, u.decision); err != nil {
		return false, err
	}
	return true, nil
}
