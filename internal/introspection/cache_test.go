package introspection

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/ratelimiter/store"
)

// recordingStore is a MemoryStore that remembers every key, value, and
// TTL written to it.
type recordingStore struct {
	*store.MemoryStore
	mu     sync.Mutex
	writes []write
}

type write struct {
	key, value string
	ttl        time.Duration
}

func newRecordingStore(t *testing.T) *recordingStore {
	t.Helper()
	s := &recordingStore{MemoryStore: store.NewMemoryStore()}
	t.Cleanup(func() { _ = s.MemoryStore.Close() })
	return s
}

func (s *recordingStore) CompareAndSwap(ctx context.Context, key string, oldVal, newVal []byte, ttl time.Duration) (bool, error) {
	s.mu.Lock()
	s.writes = append(s.writes, write{key, string(newVal), ttl})
	s.mu.Unlock()
	return s.MemoryStore.CompareAndSwap(ctx, key, oldVal, newVal, ttl)
}

func (s *recordingStore) lastWrite(t *testing.T) write {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	require.NotEmpty(t, s.writes)
	return s.writes[len(s.writes)-1]
}

func (s *recordingStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.writes)
}

// clock is a settable time source.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *clock { return &clock{now: time.Now()} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newIntrospector(t *testing.T, cfg config.IntrospectionConfig, st store.Store, opts ...Option) *Introspector {
	t.Helper()
	in, err := New(cfg, st, opts...)
	require.NoError(t, err)
	t.Cleanup(in.Close)
	return in
}

func introspect(t *testing.T, in *Introspector, token string) Outcome {
	t.Helper()
	out, err := in.Introspect(context.Background(), token, "10.0.0.1")
	require.NoError(t, err)
	return out
}

func TestIntrospect_CachesActiveTokens(t *testing.T) {
	f := newFakeIdP(t)
	f.issue(secretToken, "alice", "read", time.Hour, nil)
	in := newIntrospector(t, cfgFor(t, f), newRecordingStore(t))

	first := introspect(t, in, secretToken)
	assert.Equal(t, SourceEndpoint, first.Source)
	assert.True(t, first.Response.Active)
	second := introspect(t, in, secretToken)
	assert.Equal(t, SourceCache, second.Source)
	assert.Equal(t, "alice", second.Response.Subject)
	assert.EqualValues(t, 1, f.calls.Load(), "the second lookup made no call")

	snap := in.Stats().Snapshot()
	assert.EqualValues(t, 1, snap.Cache.Hit)
	assert.EqualValues(t, 1, snap.Cache.Miss)
	assert.EqualValues(t, 1, snap.Calls.Active)
	assert.Equal(t, 0.5, snap.Cache.HitRatio)
}

func TestIntrospect_StoresOnlyATokenHash(t *testing.T) {
	f := newFakeIdP(t)
	f.issue(secretToken, "alice", "read", time.Hour, nil)
	st := newRecordingStore(t)
	introspect(t, newIntrospector(t, cfgFor(t, f), st), secretToken)

	w := st.lastWrite(t)
	assert.True(t, strings.HasPrefix(w.key, keyPrefix))
	assert.True(t, strings.HasSuffix(w.key, ":"+tokenHash(secretToken)), w.key)
	assert.NotContains(t, w.key, secretToken)
	assert.NotContains(t, w.value, secretToken)
	assert.Len(t, tokenHash(secretToken), 64, "SHA-256, hex")
}

func TestIntrospect_TTLIsBoundedByTheTokensExpiry(t *testing.T) {
	f := newFakeIdP(t)
	f.issue("long", "alice", "", time.Hour, nil)
	f.issue("short", "alice", "", 10*time.Second, nil)
	f.issue("forever", "alice", "", 0, nil)
	f.mu.Lock()
	delete(f.tokens["forever"], "exp")
	f.tokens["expired-but-active"] = map[string]any{"active": true, "sub": "alice", "exp": time.Now().Add(-time.Minute).Unix()}
	f.mu.Unlock()
	st := newRecordingStore(t)
	in := newIntrospector(t, cfgFor(t, f), st)

	introspect(t, in, "long")
	assert.Equal(t, 30*time.Second, st.lastWrite(t).ttl, "cache_ttl")
	introspect(t, in, "short")
	ttl := st.lastWrite(t).ttl
	assert.LessOrEqual(t, ttl, 10*time.Second, "never past exp")
	assert.Greater(t, ttl, 8*time.Second)
	introspect(t, in, "forever")
	assert.Equal(t, 30*time.Second, st.lastWrite(t).ttl, "no exp: cache_ttl")

	before := st.count()
	introspect(t, in, "expired-but-active")
	assert.Equal(t, before, st.count(), "an expired token is never cached")
}

func TestIntrospect_FreshnessEnds(t *testing.T) {
	f := newFakeIdP(t)
	f.issue(secretToken, "alice", "", time.Hour, nil)
	clk := newClock()
	in := newIntrospector(t, cfgFor(t, f), newRecordingStore(t), WithClock(clk.Now))

	introspect(t, in, secretToken)
	clk.advance(29 * time.Second)
	assert.Equal(t, SourceCache, introspect(t, in, secretToken).Source)
	clk.advance(2 * time.Second)
	assert.Equal(t, SourceEndpoint, introspect(t, in, secretToken).Source, "past cache_ttl, the endpoint is asked again")
	assert.EqualValues(t, 2, f.calls.Load())
}

func TestIntrospect_RevocationTakesEffectAfterCacheTTL(t *testing.T) {
	f := newFakeIdP(t)
	f.issue(secretToken, "alice", "", time.Hour, nil)
	clk := newClock()
	in := newIntrospector(t, cfgFor(t, f), newRecordingStore(t), WithClock(clk.Now))
	introspect(t, in, secretToken)
	f.revoke(secretToken)
	assert.True(t, introspect(t, in, secretToken).Response.Active, "cached: revocation not seen yet")
	clk.advance(31 * time.Second)
	assert.False(t, introspect(t, in, secretToken).Response.Active, "seen once the cache_ttl is up")
}

func TestIntrospect_NegativeCaching(t *testing.T) {
	f := newFakeIdP(t)
	clk := newClock()

	off := newIntrospector(t, cfgFor(t, f), newRecordingStore(t), WithClock(clk.Now))
	for i := 0; i < 3; i++ {
		assert.Equal(t, SourceEndpoint, introspect(t, off, "bad").Source)
	}
	assert.EqualValues(t, 3, f.calls.Load(), "off by default: every lookup asks")

	f.calls.Store(0)
	st := newRecordingStore(t)
	on := newIntrospector(t, cfgFor(t, f, func(c *config.IntrospectionConfig) { c.NegativeCacheTTL.Duration = 5 * time.Second }), st, WithClock(clk.Now))
	assert.Equal(t, SourceEndpoint, introspect(t, on, "bad").Source)
	assert.Equal(t, 5*time.Second, st.lastWrite(t).ttl)
	var stored entry
	require.NoError(t, json.Unmarshal([]byte(st.lastWrite(t).value), &stored))
	assert.JSONEq(t, `{"active":false}`, string(stored.Body), "nothing but the fact is cached")
	assert.False(t, stored.Active)
	out := introspect(t, on, "bad")
	assert.Equal(t, SourceNegativeCache, out.Source)
	assert.False(t, out.Response.Active)
	clk.advance(6 * time.Second)
	assert.Equal(t, SourceEndpoint, introspect(t, on, "bad").Source)
	assert.EqualValues(t, 2, f.calls.Load())
}

func TestIntrospect_CacheIsPerEndpointAndClient(t *testing.T) {
	a, b := newFakeIdP(t), newFakeIdP(t)
	a.issue(secretToken, "alice", "", time.Hour, nil)
	st := newRecordingStore(t)
	introspect(t, newIntrospector(t, cfgFor(t, a), st), secretToken)

	out := introspect(t, newIntrospector(t, cfgFor(t, b), st), secretToken)
	assert.Equal(t, SourceEndpoint, out.Source, "another endpoint never reads the first one's answers")
	assert.False(t, out.Response.Active)
}

// brokenStore fails every operation.
type brokenStore struct{ *store.MemoryStore }

func (brokenStore) Load(context.Context, string) ([]byte, error) {
	return nil, errors.New("connection refused")
}

func (brokenStore) CompareAndSwap(context.Context, string, []byte, []byte, time.Duration) (bool, error) {
	return false, errors.New("connection refused")
}

func TestIntrospect_StoreOutageMeansAskingTheEndpoint(t *testing.T) {
	f := newFakeIdP(t)
	f.issue(secretToken, "alice", "", time.Hour, nil)
	ms := store.NewMemoryStore()
	defer ms.Close()
	in := newIntrospector(t, cfgFor(t, f), brokenStore{ms})
	for i := 0; i < 2; i++ {
		out := introspect(t, in, secretToken)
		assert.True(t, out.Response.Active)
		assert.Equal(t, SourceEndpoint, out.Source)
	}
	assert.EqualValues(t, 2, f.calls.Load(), "slower, never wrong")
}
