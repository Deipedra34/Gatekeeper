package apikeys

import (
	"context"
	"time"
)

// cachedKey is a record and when it was read. It's shared by every
// request using the key, so it's never changed.
type cachedKey struct {
	key     *Key
	fetched time.Time
}

// lookup returns key id's record: from the cache while it's younger than
// cache_ttl, otherwise from the store.
func (v *Verifier) lookup(ctx context.Context, id string) (*Key, error) {
	c, ok := v.cache.get(id)
	if ok && v.now().Sub(c.fetched) < v.cfg.CacheTTL.Duration {
		return c.key, nil
	}
	return v.fetch(ctx, id)
}

// fetch reads key id from the store and caches it.
func (v *Verifier) fetch(ctx context.Context, id string) (*Key, error) {
	gen, at := v.gen.Load(), v.now()
	k, err := v.store.Get(ctx, id)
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
}
