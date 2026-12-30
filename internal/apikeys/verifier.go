package apikeys

import (
	"context"
	"crypto/hmac"
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"gatekeeper/internal/config"
)

// Reason says why a key was refused, for metrics and logs. The client
// only ever learns 401, 403, or 429.
type Reason string

// Reasons, "" being a key that's fine.
const (
	ReasonUnknown     Reason = "unknown"      // malformed, no such id, or a wrong secret
	ReasonRateLimited Reason = "rate_limited" // too many failures from its address
	ReasonUnavailable Reason = "unavailable"  // the store is down and it isn't cached
	ReasonRevoked     Reason = "revoked"
	ReasonDisabled    Reason = "disabled"
	ReasonExpired     Reason = "expired"
	ReasonScope       Reason = "scope" // a route or method outside its scopes
	ReasonCIDR        Reason = "cidr"  // an address outside its allowed_cidrs
)

// Request is a key as presented, and what it's used for.
type Request struct {
	Key    string
	IP     netip.Addr
	Route  string // the matched route's label
	Method string // HTTP method
}

// Result is the verdict on a Request.
type Result struct {
	// Key is the key's record: set when it's fine, and when its secret
	// was right but it's refused for another reason. Read-only.
	Key    *Key
	Reason Reason
	// RetryAfter is how long a rate-limited address has to wait.
	RetryAfter time.Duration
}

// Forbidden reports whether the key itself is good but not for this
// request: 403 rather than 401.
func (r Result) Forbidden() bool { return r.Reason == ReasonScope || r.Reason == ReasonCIDR }

// OK reports whether the request may go on.
func (r Result) OK() bool { return r.Reason == "" }

// Verifier checks managed keys on the request path.
type Verifier struct {
	cfg    config.ManagedKeysConfig
	store  Store
	hasher *Hasher
	now    func() time.Time
	// dummy stands in for the hash of a key that doesn't exist, so
	// refusing one takes the same work as refusing a wrong secret.
	dummy []byte

	cache *lru[cachedKey]
	// unknown holds ids the store doesn't have, and when it said so. It's
	// apart from cache so a flood of made-up ids can't push out real keys.
	unknown  *lru[time.Time]
	failures *failureLimiter
	// gen counts purges (see fetch).
	gen atomic.Int64
	// down is set while the service's polls can't reach the store. A
	// cached key then isn't re-read, so no request waits for a timeout.
	down atomic.Bool
	// flight joins concurrent reads of one uncached key.
	flight singleflight.Group
}

// NewVerifier returns a Verifier over st.
func NewVerifier(cfg config.ManagedKeysConfig, st Store, h *Hasher) *Verifier {
	return &Verifier{
		cfg: cfg, store: st, hasher: h, now: time.Now, dummy: h.Hash("", ""),
		cache:    newLRU[cachedKey](cfg.CacheSize),
		failures: newFailureLimiter(cfg.MaxFailedLookups, cfg.FailedLookupWindow.Duration),
		unknown:  newLRU[time.Time](cfg.CacheSize),
	}
}

// Verify checks req's key: by id, then its secret in constant time. An
// unknown id and a wrong secret go through the same steps and come back
// the same, so neither the answer nor its timing says which it was.
func (v *Verifier) Verify(ctx context.Context, req Request) Result {
	now := v.now()
	if left, blocked := v.failures.blocked(req.IP, now); blocked {
		return Result{Reason: ReasonRateLimited, RetryAfter: left}
	}
	prefix, id, secret, err := Parse(req.Key)
	if err != nil {
		v.failures.record(req.IP, now)
		return Result{Reason: ReasonUnknown}
	}
	k, err := v.lookup(ctx, id)
	matches := v.secretMatches(k, prefix, id, secret, now)
	if errors.Is(err, ErrUnavailable) {
		return Result{Reason: ReasonUnavailable}
	}
	if !matches {
		v.failures.record(req.IP, now)
		return Result{Reason: ReasonUnknown}
	}
	// Only the holder of the right secret gets this far, so checking the
	// status tells nobody else that the key exists.
	switch k.EffectiveStatus(now) {
	case StatusActive:
	case StatusDisabled:
		return Result{Key: k, Reason: ReasonDisabled}
	case StatusExpired:
		return Result{Key: k, Reason: ReasonExpired}
	default:
		return Result{Key: k, Reason: ReasonRevoked}
	}
	if !k.allowsIP(req.IP) {
		return Result{Key: k, Reason: ReasonCIDR}
	}
	if !k.Scopes.Allows(req.Route, req.Method, v.cfg.RouteGroups) {
		return Result{Key: k, Reason: ReasonScope}
	}
	return Result{Key: k}
}

// secretMatches reports whether secret is k's, or the one its last
// rotation replaced, while that's still in its grace period. k is nil
// for an id that doesn't exist. Both comparisons always happen, against
// the dummy where there's nothing to compare with.
func (v *Verifier) secretMatches(k *Key, prefix, id, secret string, now time.Time) bool {
	got := v.hasher.Hash(id, secret)
	current, previous := v.dummy, v.dummy
	if k != nil {
		current = k.Hash
		if k.PreviousExpiresAt != nil && now.Before(*k.PreviousExpiresAt) {
			previous = k.PreviousHash
		}
	}
	isCurrent, isPrevious := hmac.Equal(got, current), hmac.Equal(got, previous)
	return k != nil && (isCurrent && k.Prefix == prefix || isPrevious && k.PreviousPrefix == prefix)
}
