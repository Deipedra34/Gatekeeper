package quota

import (
	"context"
	"io"
	"log"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/ratelimiter/store"
)

// fakeClock is a settable clock for crossing period boundaries.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

func testConfig(q config.QuotaConfig) *config.Config {
	q.Enabled = true
	if q.Timezone == "" {
		q.Timezone = "UTC"
	}
	if q.OnStoreError == "" {
		q.OnStoreError = config.QuotaFailOpen
	}
	return &config.Config{
		Routes: []config.Route{{PathPrefix: "/api"}, {PathPrefix: "/reports"}, {PathPrefix: "/free"}},
		Quotas: q,
	}
}

func newEngine(t *testing.T, q config.QuotaConfig, st store.Store, clock *fakeClock) *Engine {
	t.Helper()
	e, err := New(testConfig(q), st, WithClock(clock.Now), WithLogger(log.New(io.Discard, "", 0)))
	require.NoError(t, err)
	return e
}

// use checks and, if allowed, commits one request.
func use(t *testing.T, e *Engine, req Request, c Client) *Decision {
	t.Helper()
	d, err := e.Check(context.Background(), req, c)
	require.NoError(t, err)
	if d != nil && d.Allowed() {
		require.NoError(t, e.Commit(context.Background(), d))
	}
	return d
}

func TestEngine_TierLimitAndCalendarReset(t *testing.T) {
	clock := &fakeClock{t: time.Date(2030, 1, 31, 23, 0, 0, 0, time.UTC)}
	e := newEngine(t, config.QuotaConfig{Tiers: map[string]config.QuotaLimits{"free": {"monthly": 3}}}, store.NewMemoryStore(), clock)
	c := Client{ID: "jwt:alice", Tier: "free"}
	req := Request{Route: "/api", Method: "GET"}
	for range 3 {
		assert.True(t, use(t, e, req, c).Allowed())
	}
	d := use(t, e, req, c)
	require.False(t, d.Allowed())
	assert.Equal(t, time.Date(2030, 2, 1, 0, 0, 0, 0, time.UTC), d.RetryAt())
	assert.Equal(t, int64(3600), retryAfter(d))

	clock.Set(time.Date(2030, 2, 1, 0, 0, 1, 0, time.UTC))
	assert.True(t, use(t, e, req, c).Allowed(), "a new month starts from zero")
}

func TestEngine_TiersWithoutQuotaAndUncoveredRoutes(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	e := newEngine(t, config.QuotaConfig{
		Routes: []string{"/api"},
		Tiers:  map[string]config.QuotaLimits{"free": {"daily": 1}},
	}, store.NewMemoryStore(), clock)
	assert.True(t, e.Covers("/api"))
	assert.False(t, e.Covers("/reports"))
	d, err := e.Check(context.Background(), Request{Route: "/api"}, Client{ID: "1.2.3.4", Tier: "premium"})
	require.NoError(t, err)
	assert.Nil(t, d, "a tier without a quota is never counted")
}

func TestEngine_GroupsCountApartAndOnTop(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	e := newEngine(t, config.QuotaConfig{
		Tiers:  map[string]config.QuotaLimits{"free": {"daily": 10}},
		Groups: []config.QuotaGroup{{Name: "reports", Routes: []string{"/reports"}, Tiers: map[string]config.QuotaLimits{"free": {"daily": 2}}}},
	}, store.NewMemoryStore(), clock)
	c := Client{ID: "jwt:a", Tier: "free"}
	use(t, e, Request{Route: "/reports"}, c)
	use(t, e, Request{Route: "/reports"}, c)
	d := use(t, e, Request{Route: "/reports"}, c)
	require.False(t, d.Allowed())
	assert.Equal(t, "reports", d.Exceeded[0].Scope)
	assert.True(t, use(t, e, Request{Route: "/api"}, c).Allowed(), "other routes still have account quota")
}

func TestEngine_ConfigOverrideReplacesTierLimit(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	e := newEngine(t, config.QuotaConfig{
		Tiers:     map[string]config.QuotaLimits{"free": {"daily": 1}},
		Overrides: []config.QuotaOverride{{APIKey: "secret", Limits: config.QuotaLimits{"daily": 3}}},
	}, store.NewMemoryStore(), clock)
	c := Client{ID: OverrideClient(config.QuotaOverride{APIKey: "secret"}), Tier: "free"}
	assert.Regexp(t, `^key:[0-9a-f]{12}$`, c.ID)
	for range 3 {
		assert.True(t, use(t, e, Request{Route: "/api"}, c).Allowed())
	}
	assert.False(t, use(t, e, Request{Route: "/api"}, c).Allowed())
}

func TestEngine_AdminOverrideAndGrantWithExpiry(t *testing.T) {
	clock := &fakeClock{t: time.Date(2030, 6, 1, 10, 0, 0, 0, time.UTC)}
	st := store.NewMemoryStore()
	e := newEngine(t, config.QuotaConfig{Tiers: map[string]config.QuotaLimits{"free": {"daily": 1}}}, st, clock)
	ctx := context.Background()
	c := Client{ID: "jwt:bob", Tier: "free"}
	req := Request{Route: "/api"}
	use(t, e, req, c)
	assert.False(t, use(t, e, req, c).Allowed())

	g, err := e.AddGrant(ctx, c.ID, AccountScope, "daily", 2, clock.Now().Add(time.Hour))
	require.NoError(t, err)
	assert.Equal(t, int64(2), g.Amount)
	assert.True(t, use(t, e, req, c).Allowed())
	assert.True(t, use(t, e, req, c).Allowed())
	assert.False(t, use(t, e, req, c).Allowed())

	clock.Set(clock.Now().Add(2 * time.Hour)) // the grant expired
	require.NoError(t, e.SetOverride(ctx, c.ID, AccountScope, config.QuotaLimits{"daily": 5}))
	d := use(t, e, req, c)
	assert.True(t, d.Allowed())
	assert.Equal(t, int64(5), d.Checks[0].Limit)

	u, err := e.Usage(ctx, c)
	require.NoError(t, err)
	assert.Empty(t, u.Grants, "expired grants aren't reported")
	assert.Equal(t, int64(5), u.Overrides[""]["daily"])
	require.NoError(t, e.SetOverride(ctx, c.ID, AccountScope, nil))
	assert.False(t, use(t, e, req, c).Allowed(), "back to the tier's limit")

	_, err = e.AddGrant(ctx, c.ID, AccountScope, "daily", 1, clock.Now().Add(-time.Second))
	assert.Error(t, err)
}

func TestEngine_WeightedCost(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	e := newEngine(t, config.QuotaConfig{
		Tiers: map[string]config.QuotaLimits{"free": {"daily": 10}},
		Costs: []config.QuotaCost{
			{Route: "/api", Methods: []string{"POST"}, Cost: 4},
			{Route: "/api", WebSocket: true, Cost: 3},
			{Route: "/free", Cost: 0},
		},
	}, store.NewMemoryStore(), clock)
	c := Client{ID: "jwt:w", Tier: "free"}
	assert.Equal(t, int64(4), use(t, e, Request{Route: "/api", Method: "POST"}, c).Cost)
	assert.Equal(t, int64(3), use(t, e, Request{Route: "/api", Method: "GET", WebSocket: true}, c).Cost)
	assert.Equal(t, int64(1), use(t, e, Request{Route: "/api", Method: "GET"}, c).Cost)
	d := use(t, e, Request{Route: "/api", Method: "POST"}, c)
	assert.False(t, d.Allowed(), "8 used, 4 more doesn't fit 10")
	assert.True(t, use(t, e, Request{Route: "/free"}, c).Allowed())
}

func TestCosts_GRPCMethods(t *testing.T) {
	c := NewCosts([]config.QuotaCost{
		{Route: "/g", GRPCMethod: "pkg.Svc/Heavy", Cost: 9},
		{Route: "/g", GRPCMethod: "pkg.Other/*", Cost: 2},
	})
	assert.Equal(t, int64(9), c.For(Request{Route: "/g", GRPCMethod: "/pkg.Svc/Heavy"}))
	assert.Equal(t, int64(1), c.For(Request{Route: "/g", GRPCMethod: "/pkg.Svc/Light"}))
	assert.Equal(t, int64(2), c.For(Request{Route: "/g", GRPCMethod: "/pkg.Other/Any"}))
	assert.Equal(t, int64(1), c.For(Request{Route: "/g", Method: "POST"}))
}

func TestEngine_RollingPeriod(t *testing.T) {
	clock := &fakeClock{t: time.Date(2030, 6, 1, 10, 0, 0, 0, time.UTC)}
	e := newEngine(t, config.QuotaConfig{Tiers: map[string]config.QuotaLimits{"free": {"rolling_24h": 2}}}, store.NewMemoryStore(), clock)
	c := Client{ID: "jwt:r", Tier: "free"}
	use(t, e, Request{Route: "/api"}, c)
	clock.Set(clock.Now().Add(12 * time.Hour))
	use(t, e, Request{Route: "/api"}, c)
	d := use(t, e, Request{Route: "/api"}, c)
	require.False(t, d.Allowed())
	assert.Equal(t, time.Date(2030, 6, 2, 10, 0, 0, 0, time.UTC), d.RetryAt())
	clock.Set(time.Date(2030, 6, 2, 10, 0, 0, 0, time.UTC))
	assert.True(t, use(t, e, Request{Route: "/api"}, c).Allowed(), "the first request dropped out")
}
