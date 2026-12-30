package apikeys

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// cachedKey is a record and when it was read. It's shared by every
// request using the key, so it's never changed.
type cachedKey struct {
	key     *Key
	fetched time.Time
}

// lookup returns key id's record: from the cache while it's younger than
// cache_ttl, otherwise from the store. An id the store didn't have is
// remembered for negative_cache_ttl, so guessing the same ones over and
// over never reaches it.
func (v *Verifier) lookup(ctx context.Context, id string) (*Key, error) {
	c, ok := v.cache.get(id)
	if ok && v.now().Sub(c.fetched) < v.cfg.CacheTTL.Duration {
		return c.key, nil
	}
	if ok && v.down.Load() && v.now().Sub(c.fetched) < v.cfg.StaleGrace.Duration {
		return c.key, nil
	}
	if at, ok := v.unknown.get(id); ok && v.now().Sub(at) < v.cfg.NegativeCacheTTL.Duration {
		return nil, ErrNotFound
	}
	k, err := v.fetchOnce(ctx, id)
	if err != nil && !errors.Is(err, ErrNotFound) {
		// The store can't be reached: a key verified before keeps working
		// for stale_grace, counted from when it was read. Any other is
		// refused: there's no telling whether it's good.
		if ok && v.now().Sub(c.fetched) < v.cfg.StaleGrace.Duration {
			return c.key, nil
		}
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return k, err
}

// ErrUnavailable is a lookup's error when the key store can't be reached
// and the key isn't cached.
var ErrUnavailable = errors.New("apikeys: key store unavailable")

// lookupTimeout bounds one read of the store.
const lookupTimeout = 2 * time.Second

// fetchOnce is fetch, shared by every request waiting for the same key.
// The read doesn't use any one request's context, so a client that goes
// away doesn't fail the others. Reads from before and after a purge are
// never shared.
func (v *Verifier) fetchOnce(ctx context.Context, id string) (*Key, error) {
	ch := v.flight.DoChan(id+"/"+strconv.FormatInt(v.gen.Load(), 10), func() (any, error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lookupTimeout)
		defer cancel()
		return v.fetch(ctx, id)
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		k, _ := r.Val.(*Key)
		return k, r.Err
	}
}

// fetch reads key id from the store and caches it.
func (v *Verifier) fetch(ctx context.Context, id string) (*Key, error) {
	gen, at := v.gen.Load(), v.now()
	k, err := v.store.Get(ctx, id)
	if errors.Is(err, ErrNotFound) && v.gen.Load() == gen {
		v.cache.remove(id)
		v.unknown.put(id, at)
	}
	if err != nil {
		return nil, err
	}
	// Purged while reading: this may be the record from before the
	// change, so it serves this request but isn't kept.
	if v.gen.Load() == gen {
		v.cache.put(id, cachedKey{k, at})
	}
	return k, nil
}

// Purge forgets every cached record, so the next use of each key reads
// it again.
func (v *Verifier) Purge() {
	v.gen.Add(1)
	v.cache.purge()
	v.unknown.purge()
}
