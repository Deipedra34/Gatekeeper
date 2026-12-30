package apikeys

import (
	"context"
	"errors"
	"io"
	"log"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/ratelimiter/store"
)

var testIP = netip.MustParseAddr("192.0.2.1")

// testConfig is a loaded-looking config with managed keys on, and slow
// background work, so tests decide when it happens.
func testConfig() *config.Config {
	d := func(v time.Duration) config.Duration { return config.Duration{Duration: v} }
	return &config.Config{
		RateLimit: config.RateLimitConfig{Tiers: map[string]config.TierLimit{"default": {}, "premium": {}}},
		Routes:    []config.Route{{PathPrefix: "/a"}, {PathPrefix: "/b"}},
		APIKeys: config.APIKeysConfig{Managed: &config.ManagedKeysConfig{
			Enabled: true, Backend: config.ManagedKeysStore, Prefix: "gk_live",
			CacheTTL: d(time.Hour), CacheSize: 100, NegativeCacheTTL: d(time.Hour), PollInterval: d(time.Hour),
			StaleGrace: d(2 * time.Hour), RotationGrace: d(time.Hour), LastUsedFlushInterval: d(time.Hour),
			MaxFailedLookups: 1000, FailedLookupWindow: d(time.Minute),
			RouteGroups: map[string][]string{"readers": {"/b"}},
		}},
	}
}

func testHasher(t testing.TB) *Hasher {
	t.Helper()
	h, err := NewHasher([]byte("test-pepper-test-pepper-test-pepper"))
	require.NoError(t, err)
	return h
}

// countingStore counts reads, and fails while down is set.
type countingStore struct {
	Store
	gets atomic.Int64
	down atomic.Bool
	slow time.Duration
}

var errDown = errors.New("store down")

func (s *countingStore) Get(ctx context.Context, id string) (*Key, error) {
	s.gets.Add(1)
	time.Sleep(s.slow)
	if s.down.Load() {
		return nil, errDown
	}
	return s.Store.Get(ctx, id)
}

func (s *countingStore) Version(ctx context.Context) (Version, error) {
	if s.down.Load() {
		return Version{}, errDown
	}
	return s.Store.Version(ctx)
}

// clock is a time tests move by hand.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// newTestService runs a service on ks (a memory store when nil).
func newTestService(t testing.TB, cfg *config.Config, ks Store) (*Service, *countingStore, *clock) {
	t.Helper()
	if ks == nil {
		st := store.NewMemoryStore()
		t.Cleanup(func() { st.Close() })
		ks = NewKVStore(st)
	}
	cs := &countingStore{Store: ks}
	t.Setenv("APIKEYS_TEST_PEPPER", "test-pepper-test-pepper-test-pepper")
	cfg.APIKeys.Managed.PepperEnv = "APIKEYS_TEST_PEPPER"
	c := &clock{t: time.Now()}
	s, err := newService(*cfg.APIKeys.Managed, cs, metrics.New(), log.New(io.Discard, "", 0), c.now)
	require.NoError(t, err)
	s.UseConfig(cfg)
	t.Cleanup(s.Close)
	return s, cs, c
}

// mustCreate makes a key for owner acme, changed by edit.
func mustCreate(t testing.TB, s *Service, edit func(*Spec)) (*Key, string) {
	t.Helper()
	spec := Spec{Name: "test", Owner: "acme"}
	if edit != nil {
		edit(&spec)
	}
	k, full, err := s.Create(context.Background(), spec, "token:ops")
	require.NoError(t, err)
	return k, full
}

func verify(s *Service, key string) Result {
	return s.Verify(context.Background(), Request{Key: key, IP: testIP, Route: "/a", Method: "GET"})
}
