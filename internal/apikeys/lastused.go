package apikeys

import (
	"context"
	"sync"
	"time"
)

// lastUsed collects when keys were used, to be written to the store in
// batches: verifying a key only ever touches this map.
type lastUsed struct {
	mu   sync.Mutex
	used map[string]time.Time
}

func (l *lastUsed) mark(id string, at time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.used == nil {
		l.used = map[string]time.Time{}
	}
	if at.After(l.used[id]) {
		l.used[id] = at
	}
}

// flush writes what was collected to st. When that fails it's kept for
// the next flush; the map holds each key once, so it can't grow past the
// number of keys.
func (l *lastUsed) flush(ctx context.Context, st Store) error {
	l.mu.Lock()
	batch := l.used
	l.used = nil
	l.mu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	err := st.Touch(ctx, batch)
	if err != nil {
		for id, at := range batch {
			l.mark(id, at)
		}
	}
	return err
}

// touch records that k was used at at, unless it was used later already.
func (k *Key) touch(at time.Time) {
	if k.LastUsedAt == nil || at.After(*k.LastUsedAt) {
		at = at.UTC()
		k.LastUsedAt = &at
	}
}
