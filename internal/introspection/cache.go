package introspection

import (
	"context"
	"encoding/json"
	"time"

	"gatekeeper/internal/ratelimiter/store"
)

// entry is a cached introspection result: the endpoint's response, and
// until when it may be used without asking again.
type entry struct {
	Body       json.RawMessage `json:"body"`
	Active     bool            `json:"active"`
	FreshUntil int64           `json:"fresh_until"` // Unix nanoseconds
	// CheckedAt is when the endpoint said this.
	CheckedAt int64 `json:"checked_at"`
}

func (e *entry) fresh(now time.Time) bool { return now.UnixNano() < e.FreshUntil }

// cached is an entry as loaded, with the bytes it was loaded from, which
// a later write compares against.
type cached struct {
	entry *entry
	raw   []byte
}

// load returns the cached entry for key, or nil when there's none. A
// store error counts as a miss: the endpoint is asked instead, so a
// store outage costs latency, never a wrong answer.
func load(ctx context.Context, st store.Store, key string) cached {
	raw, err := st.Load(ctx, key)
	if err != nil {
		return cached{}
	}
	var e entry
	if json.Unmarshal(raw, &e) != nil || len(e.Body) == 0 {
		return cached{raw: raw}
	}
	return cached{entry: &e, raw: raw}
}

// save stores e under key for ttl, replacing prev (what load returned).
// It's best effort: if another request wrote the key meanwhile, its
// write stands — both came from the endpoint.
func save(ctx context.Context, st store.Store, key string, prev cached, e *entry, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return
	}
	_, _ = st.CompareAndSwap(ctx, key, prev.raw, raw, ttl)
}

// positiveTTL is how long an active result may be used without asking
// again: cacheTTL, or less if the token expires sooner. 0 means it can't
// be cached at all (it has already expired).
func positiveTTL(r *Response, now time.Time, cacheTTL time.Duration) time.Duration {
	ttl := cacheTTL
	if r.Expires != 0 {
		if left := time.Unix(r.Expires, 0).Sub(now); left < ttl {
			ttl = left
		}
	}
	if ttl < 0 {
		return 0
	}
	return ttl
}
