package apikeys

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"gatekeeper/internal/ratelimiter/store"
)

// kvStore keeps keys in the gateway's store: one JSON record per key under
// apikey:<id>, and the version under apikey-version. With Redis, every
// instance sees the same keys and the same version.
type kvStore struct {
	st  store.Store
	now func() time.Time
}

const (
	kvKeyPrefix  = "apikey:"
	kvVersionKey = "apikey-version"
	maxCASTries  = 32
)

// NewKVStore returns a Store keeping keys in st. Keys never use a
// FallbackStore's in-memory secondary: while Redis is down it's empty, so
// every key would look unknown, and one created there would be lost.
// They go to the primary, whose errors say the store is unavailable.
func NewKVStore(st store.Store) Store {
	if f, ok := st.(interface{ Primary() store.Store }); ok {
		st = f.Primary()
	}
	return &kvStore{st: st, now: time.Now}
}

func (s *kvStore) Get(ctx context.Context, id string) (*Key, error) {
	raw, err := s.st.Load(ctx, kvKeyPrefix+id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var k Key
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, err
	}
	return &k, nil
}

func (s *kvStore) Create(ctx context.Context, k *Key) error {
	raw, err := json.Marshal(k)
	if err != nil {
		return err
	}
	ok, err := s.st.CompareAndSwap(ctx, kvKeyPrefix+k.ID, nil, raw, 0)
	if err != nil {
		return err
	}
	if !ok {
		return ErrExists
	}
	return s.bump(ctx)
}

func (s *kvStore) Update(ctx context.Context, id string, fn func(*Key) error) (*Key, error) {
	k, err := s.swap(ctx, id, fn)
	if err != nil {
		return nil, err
	}
	return k, s.bump(ctx)
}

func (s *kvStore) Touch(ctx context.Context, used map[string]time.Time) error {
	for id, at := range used {
		_, err := s.swap(ctx, id, func(k *Key) error { k.touch(at); return nil })
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return nil
}

// swap applies fn to key id's record, without moving the version on.
func (s *kvStore) swap(ctx context.Context, id string, fn func(*Key) error) (*Key, error) {
	for range maxCASTries {
		old, err := s.st.Load(ctx, kvKeyPrefix+id)
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		var k Key
		if err := json.Unmarshal(old, &k); err != nil {
			return nil, err
		}
		if err := fn(&k); err != nil {
			return nil, err
		}
		next, err := json.Marshal(&k)
		if err != nil {
			return nil, err
		}
		ok, err := s.st.CompareAndSwap(ctx, kvKeyPrefix+id, old, next, 0)
		if err != nil {
			return nil, err
		}
		if ok {
			return &k, nil
		}
	}
	return nil, errors.New("apikeys: too many concurrent updates; try again")
}

func (s *kvStore) List(ctx context.Context) ([]*Key, error) {
	c, ok := s.st.(store.Counters)
	if !ok {
		return nil, errors.New("apikeys: this store can't list keys")
	}
	ids, err := c.ScanKeys(ctx, kvKeyPrefix)
	if err != nil {
		return nil, err
	}
	out := make([]*Key, 0, len(ids))
	for _, full := range ids {
		k, err := s.Get(ctx, full[len(kvKeyPrefix):])
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

func (s *kvStore) Version(ctx context.Context) (Version, error) {
	raw, err := s.st.Load(ctx, kvVersionKey)
	if errors.Is(err, store.ErrNotFound) {
		return Version{}, nil
	}
	if err != nil {
		return Version{}, err
	}
	var v Version
	err = json.Unmarshal(raw, &v)
	return v, err
}

// bump moves the version on after a change.
func (s *kvStore) bump(ctx context.Context) error {
	for range maxCASTries {
		old, err := s.st.Load(ctx, kvVersionKey)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		var v Version
		if old != nil {
			if err := json.Unmarshal(old, &v); err != nil {
				return err
			}
		}
		next, _ := json.Marshal(Version{N: v.N + 1, At: s.now().UTC()})
		ok, err := s.st.CompareAndSwap(ctx, kvVersionKey, old, next, 0)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return errors.New("apikeys: too many concurrent updates; try again")
}
