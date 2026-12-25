package store

import (
	"context"
	"io"
	"log"
	"sort"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCounters_Conformance(t *testing.T) {
	mr := miniredis.RunT(t)
	stores := map[string]Counters{
		"memory":   NewMemoryStore(),
		"redis":    NewRedisStore(mr.Addr(), "", 0, time.Second),
		"fallback": NewFallbackStore(NewRedisStore(mr.Addr(), "", 0, time.Second), NewMemoryStore(), time.Hour, log.New(io.Discard, "", 0)),
	}
	for name, c := range stores {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			p := "q-" + name + ":"
			exp := time.Now().Add(time.Hour)
			got, err := c.AddCounters(ctx, []string{p + "a", p + "b"}, 3, []time.Time{exp, exp})
			require.NoError(t, err)
			assert.Equal(t, []int64{3, 3}, got)
			got, err = c.AddCounters(ctx, []string{p + "a"}, 2, []time.Time{time.Now().Add(time.Minute)})
			require.NoError(t, err)
			assert.Equal(t, []int64{5}, got)

			vals, err := c.LoadCounters(ctx, []string{p + "a", p + "missing", p + "b"})
			require.NoError(t, err)
			assert.Equal(t, []int64{5, 0, 3}, vals)

			keys, err := c.ScanKeys(ctx, p)
			require.NoError(t, err)
			sort.Strings(keys)
			assert.Equal(t, []string{p + "a", p + "b"}, keys)

			if name == "redis" {
				assert.InDelta(t, time.Hour.Seconds(), mr.TTL(p+"a").Seconds(), 2, "the first expiry stands")
			}
		})
	}
}

func TestMemoryStore_CountersExpire(t *testing.T) {
	s := NewMemoryStore()
	defer s.Close()
	ctx := context.Background()
	_, err := s.AddCounters(ctx, []string{"k"}, 1, []time.Time{time.Now().Add(-time.Second)})
	require.NoError(t, err)
	vals, err := s.LoadCounters(ctx, []string{"k"})
	require.NoError(t, err)
	assert.Equal(t, []int64{0}, vals)
}

func TestGlobEscape(t *testing.T) {
	assert.Equal(t, `quota:\*\?\[x\]`, globEscape("quota:*?[x]"))
}
