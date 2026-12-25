package quota

import (
	"context"
	"errors"
	"strconv"
	"time"

	"gatekeeper/internal/ratelimiter/store"
)

// countersFor returns st's quota counters: its own when it keeps them
// (the memory, Redis, and fallback stores all do), and otherwise ones
// built on its compare-and-swap, which are atomic per key but not across
// keys, and can't be scanned for the usage export.
func countersFor(st store.Store) store.Counters {
	if c, ok := st.(store.Counters); ok {
		return c
	}
	return casCounters{st}
}

// errNoScan is the usage export's error on a store that can't list keys.
var errNoScan = errors.New("quota: this store can't list counters")

type casCounters struct{ st store.Store }

func (c casCounters) AddCounters(ctx context.Context, keys []string, n int64, expireAt []time.Time) ([]int64, error) {
	out := make([]int64, len(keys))
	for i, key := range keys {
		ttl := time.Hour
		if i < len(expireAt) {
			ttl = time.Until(expireAt[i])
		}
		for {
			old, err := c.st.Load(ctx, key)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			next := n
			if old != nil {
				next += store.DecodeCounter(old)
			}
			ok, err := c.st.CompareAndSwap(ctx, key, old, []byte(strconv.FormatInt(next, 10)), ttl)
			if err != nil {
				return nil, err
			}
			if ok {
				out[i] = next
				break
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func (c casCounters) LoadCounters(ctx context.Context, keys []string) ([]int64, error) {
	out := make([]int64, len(keys))
	for i, key := range keys {
		v, err := c.st.Load(ctx, key)
		switch {
		case errors.Is(err, store.ErrNotFound):
		case err != nil:
			return nil, err
		default:
			out[i] = store.DecodeCounter(v)
		}
	}
	return out, nil
}

func (c casCounters) ScanKeys(context.Context, string) ([]string, error) { return nil, errNoScan }
