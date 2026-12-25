package quota

import (
	"context"
	"errors"
	"io"
	"log"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/ratelimiter/store"
)

func TestEngine_MultiInstanceRedis(t *testing.T) {
	mr := miniredis.RunT(t)
	clock := &fakeClock{t: time.Now()}
	q := config.QuotaConfig{Tiers: map[string]config.QuotaLimits{"free": {"monthly": 100}}}
	a := newEngine(t, q, store.NewRedisStore(mr.Addr(), "", 0, time.Second), clock)
	b := newEngine(t, q, store.NewRedisStore(mr.Addr(), "", 0, time.Second), clock)
	c := Client{ID: "jwt:shared", Tier: "free"}
	done := make(chan struct{})
	for _, e := range []*Engine{a, b} {
		go func() {
			defer func() { done <- struct{}{} }()
			for range 50 {
				d, err := e.Check(context.Background(), Request{Route: "/api"}, c)
				if err == nil {
					_ = e.Commit(context.Background(), d)
				}
			}
		}()
	}
	<-done
	<-done
	d, err := a.Check(context.Background(), Request{Route: "/api"}, c)
	require.NoError(t, err)
	assert.Equal(t, int64(100), d.Checks[0].Used, "no update lost across instances")
	assert.False(t, d.Allowed())
	ttl := mr.TTL(d.Checks[0].key)
	assert.Greater(t, ttl, time.Duration(0), "counters expire")
	assert.LessOrEqual(t, ttl, time.Until(d.Checks[0].window.End.Add(expiryGrace))+time.Second)

	rows, err := a.Export(context.Background(), "monthly", clock.Now())
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, int64(100), rows[0].Used)
}

// failingStore fails every operation.
type failingStore struct{ store.Store }

var errDown = errors.New("store down")

func (failingStore) Load(context.Context, string) ([]byte, error) { return nil, errDown }
func (failingStore) LoadCounters(context.Context, []string) ([]int64, error) {
	return nil, errDown
}
func (failingStore) AddCounters(context.Context, []string, int64, []time.Time) ([]int64, error) {
	return nil, errDown
}
func (failingStore) ScanKeys(context.Context, string) ([]string, error) { return nil, errDown }

func TestEngine_StoreErrorModes(t *testing.T) {
	for mode, refuse := range map[string]bool{config.QuotaFailOpen: false, config.QuotaFailClosed: true} {
		e := newEngine(t, config.QuotaConfig{OnStoreError: mode, Tiers: map[string]config.QuotaLimits{"free": {"daily": 1}}},
			failingStore{}, &fakeClock{t: time.Now()})
		c := Client{ID: "jwt:f", Tier: "free"}
		_, err := e.Check(context.Background(), Request{Route: "/api"}, c)
		require.Error(t, err)
		assert.Equal(t, refuse, e.StoreError("check", c, err), mode)
		assert.False(t, e.StoreError("commit", c, err), "a failed commit never refuses")
	}
}

func TestFallbackStore_CountsInMemoryWhileRedisIsDown(t *testing.T) {
	mr := miniredis.RunT(t)
	fs := store.NewFallbackStore(store.NewRedisStore(mr.Addr(), "", 0, 100*time.Millisecond), store.NewMemoryStore(), time.Hour, nopLogger())
	defer fs.Close()
	e := newEngine(t, config.QuotaConfig{Tiers: map[string]config.QuotaLimits{"free": {"daily": 5}}}, fs, &fakeClock{t: time.Now()})
	c := Client{ID: "jwt:fb", Tier: "free"}
	use(t, e, Request{Route: "/api"}, c)
	mr.Close()
	d := use(t, e, Request{Route: "/api"}, c)
	require.NotNil(t, d, "the in-memory fallback answers")
	assert.True(t, d.Allowed())
}

func nopLogger() *log.Logger { return log.New(io.Discard, "", 0) }
