package introspection

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/circuitbreaker"
	"gatekeeper/internal/config"
)

func TestIntrospect_ConcurrentLookupsShareOneCall(t *testing.T) {
	f := newFakeIdP(t)
	f.issue(secretToken, "alice", "", time.Hour, nil)
	f.block = make(chan struct{})
	in := newIntrospector(t, cfgFor(t, f), newRecordingStore(t))

	const n = 50
	var wg sync.WaitGroup
	results := make(chan Outcome, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := in.Introspect(context.Background(), secretToken, "10.0.0.1")
			assert.NoError(t, err)
			results <- out
		}()
	}
	// Everyone has had time to miss the cache and join the call.
	time.Sleep(200 * time.Millisecond)
	close(f.block)
	wg.Wait()
	close(results)

	assert.EqualValues(t, 1, f.calls.Load(), "fifty concurrent lookups, one call")
	for out := range results {
		assert.True(t, out.Response.Active)
	}
}

func TestIntrospect_OneCallerGivingUpDoesntFailTheOthers(t *testing.T) {
	f := newFakeIdP(t)
	f.issue(secretToken, "alice", "", time.Hour, nil)
	f.block = make(chan struct{})
	in := newIntrospector(t, cfgFor(t, f), newRecordingStore(t))

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() {
		_, err := in.Introspect(ctx, secretToken, "10.0.0.1")
		first <- err
	}()
	time.Sleep(50 * time.Millisecond)
	second := make(chan Outcome, 1)
	go func() {
		out, err := in.Introspect(context.Background(), secretToken, "10.0.0.2")
		assert.NoError(t, err)
		second <- out
	}()
	time.Sleep(50 * time.Millisecond)
	cancel() // the client that started the call hangs up
	close(f.block)

	assert.NoError(t, <-first, "the shared call isn't tied to its starter's context")
	assert.True(t, (<-second).Response.Active)
	assert.EqualValues(t, 1, f.calls.Load())
}

func TestIntrospect_CircuitBreakerOpens(t *testing.T) {
	f := newFakeIdP(t)
	f.setStatus(http.StatusInternalServerError)
	in := newIntrospector(t, cfgFor(t, f, func(c *config.IntrospectionConfig) {
		c.CircuitBreaker.FailureThreshold = 3
		c.CircuitBreaker.OpenDuration.Duration = time.Minute
	}), newRecordingStore(t))

	for i := 0; i < 3; i++ {
		_, err := in.Introspect(context.Background(), "t", "10.0.0.1")
		assert.ErrorIs(t, err, ErrUnavailable)
	}
	assert.Equal(t, circuitbreaker.Open, in.BreakerState())
	for i := 0; i < 5; i++ {
		_, err := in.Introspect(context.Background(), "t", "10.0.0.1")
		assert.ErrorIs(t, err, ErrCircuitOpen)
		assert.ErrorIs(t, err, ErrUnavailable)
	}
	assert.EqualValues(t, 3, f.calls.Load(), "an open breaker makes no calls")
	snap := in.Stats().Snapshot()
	assert.EqualValues(t, 5, snap.BreakerRefused)
	assert.EqualValues(t, 3, snap.Calls.Error)
	assert.Equal(t, "endpoint answered 500", snap.LastError)
	assert.NotNil(t, snap.LastErrorAt)
}

func TestIntrospect_InactiveAnswersDontTripTheBreaker(t *testing.T) {
	f := newFakeIdP(t)
	in := newIntrospector(t, cfgFor(t, f, func(c *config.IntrospectionConfig) { c.CircuitBreaker.FailureThreshold = 2 }), newRecordingStore(t))
	for i := 0; i < 10; i++ {
		assert.False(t, introspect(t, in, "made-up").Response.Active)
	}
	assert.Equal(t, circuitbreaker.Closed, in.BreakerState(), "\"inactive\" is an answer, not a failure")
}

// seen primes in's cache with an active token, then breaks the endpoint
// and moves past cache_ttl.
func seenThenOutage(t *testing.T, onError string) (*Introspector, *fakeIdP, *clock) {
	t.Helper()
	f := newFakeIdP(t)
	f.issue(secretToken, "alice", "read", time.Hour, nil)
	clk := newClock()
	in := newIntrospector(t, cfgFor(t, f, func(c *config.IntrospectionConfig) {
		c.OnError = onError
		c.MaxStale.Duration = 5 * time.Minute
	}), newRecordingStore(t), WithClock(clk.Now))
	introspect(t, in, secretToken)
	f.setStatus(http.StatusServiceUnavailable)
	clk.advance(time.Minute)
	return in, f, clk
}

func TestIntrospect_FailClosed(t *testing.T) {
	in, _, _ := seenThenOutage(t, config.IntrospectionFailClosed)
	_, err := in.Introspect(context.Background(), secretToken, "10.0.0.1")
	assert.ErrorIs(t, err, ErrUnavailable, "without the endpoint's answer, no token is accepted")
}

func TestIntrospect_StaleWhileError(t *testing.T) {
	in, f, clk := seenThenOutage(t, config.IntrospectionStaleWhileError)

	out, err := in.Introspect(context.Background(), secretToken, "10.0.0.1")
	require.NoError(t, err)
	assert.Equal(t, SourceStale, out.Source)
	assert.True(t, out.Response.Active)
	assert.EqualValues(t, 1, in.Stats().Snapshot().Cache.Stale)

	_, err = in.Introspect(context.Background(), "never-seen", "10.0.0.1")
	assert.ErrorIs(t, err, ErrUnavailable, "only tokens confirmed active are served stale")

	clk.advance(3*time.Minute + 58*time.Second) // 4m58s since it was confirmed
	_, err = in.Introspect(context.Background(), secretToken, "10.0.0.1")
	assert.NoError(t, err, "still within max_stale of when it was confirmed")
	clk.advance(3 * time.Second) // 5m01s
	_, err = in.Introspect(context.Background(), secretToken, "10.0.0.1")
	assert.ErrorIs(t, err, ErrUnavailable, "past max_stale")

	f.setStatus(0)
	out, err = in.Introspect(context.Background(), secretToken, "10.0.0.1")
	require.NoError(t, err)
	assert.Equal(t, SourceEndpoint, out.Source, "once the endpoint is back, it's asked")
}

func TestIntrospect_StaleNeverOutlivesTheToken(t *testing.T) {
	f := newFakeIdP(t)
	f.issue(secretToken, "alice", "", 90*time.Second, nil)
	clk := newClock()
	st := newRecordingStore(t)
	in := newIntrospector(t, cfgFor(t, f, func(c *config.IntrospectionConfig) {
		c.OnError = config.IntrospectionStaleWhileError
	}), st, WithClock(clk.Now))
	introspect(t, in, secretToken)
	assert.LessOrEqual(t, st.lastWrite(t).ttl, 90*time.Second, "kept for max_stale, but never past exp")

	f.setStatus(http.StatusServiceUnavailable)
	clk.advance(2 * time.Minute)
	out, err := in.Introspect(context.Background(), secretToken, "10.0.0.1")
	if err == nil {
		// Within max_stale of the check; the policy refuses it anyway.
		assert.Equal(t, ReasonExpired, Policy{}.Check(out.Response, clk.Now()))
	}
}

func TestIntrospect_PerAddressRateLimit(t *testing.T) {
	f := newFakeIdP(t)
	f.issue("cached", "alice", "", time.Hour, nil)
	in := newIntrospector(t, cfgFor(t, f, func(c *config.IntrospectionConfig) {
		c.PerIPRateLimit = config.IntrospectionRateLimit{RequestsPerSecond: 0.001, Burst: 3}
	}), newRecordingStore(t))

	_, err := in.Introspect(context.Background(), "cached", "10.0.0.1")
	require.NoError(t, err)
	for i := 0; i < 2; i++ {
		_, err := in.Introspect(context.Background(), "made-up-"+string(rune('a'+i)), "10.0.0.1")
		require.NoError(t, err)
	}
	_, err = in.Introspect(context.Background(), "made-up-z", "10.0.0.1")
	assert.ErrorIs(t, err, ErrRateLimited, "a fourth call from the address is refused")
	assert.NotErrorIs(t, err, ErrUnavailable)

	_, err = in.Introspect(context.Background(), "cached", "10.0.0.1")
	assert.NoError(t, err, "a cached token costs no call, so it's never limited")
	_, err = in.Introspect(context.Background(), "made-up-y", "10.0.0.2")
	assert.NoError(t, err, "other addresses have their own allowance")
	assert.EqualValues(t, 4, f.calls.Load())
	assert.EqualValues(t, 1, in.Stats().Snapshot().RateLimited)
}
