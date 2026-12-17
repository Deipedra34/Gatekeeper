package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/cache"
	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/ratelimiter/store"
)

func TestMirror_WebSocketUpgradesAreNeverMirrored(t *testing.T) {
	checkLeaks(t)
	primaryWS, handshakes := wsVariantBackend(t)
	shadow := newShadowBackend(t, "shadow", nil)
	router := newMirrorRouter(t, nil, mirrorRouteTo(primaryWS.URL, mirrorSection(shadow.URL())))
	gw := gatewayFor(t, router)

	c := dialOK(t, wsURL(gw, "/chat"), nil)
	roundTrip(t, c, "hello")
	assert.Equal(t, int32(1), handshakes.Load())
	shadow.never(t, "a WebSocket handshake isn't a request to replay")
}

func TestMirror_GRPCRequestsAreNeverMirrored(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), unsafeSection(shadow.URL())))

	assert.True(t, router.neverMirrored(grpcRequest()))
	serveMirror(router, grpcRequest())
	shadow.never(t, "gRPC calls aren't mirrored, even with POST allowed")
}

func TestMirror_HealthAndMetricsPathsAreNeverMirrored(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	router, err := NewRouter([]config.Route{mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL()))},
		noRetryProxyConfig(), nil, nil, WithMetricsPath("/metrics"))
	require.NoError(t, err)
	t.Cleanup(router.Close)

	paths := []string{"/metrics", "/healthz", "/health", "/livez", "/readyz", "/readyz/db", "/_dashboard/x"}
	for _, p := range paths {
		require.Equal(t, http.StatusOK, mirrorGet(router, p).Code, p)
	}
	assert.Len(t, primary.requests(), len(paths), "the primary still serves them")
	shadow.never(t, "health checks and metrics scrapes aren't mirrored")

	mirrorGet(router, "/healthzz")
	assert.Equal(t, "/healthzz", shadow.waitFor(t, 1)[0].Path, "only the paths themselves and below are exempt")
}

func TestMirror_MirroredRequestsAreNotMirroredAgain(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL())))

	mirrorGet(router, "/x", "X-Gatekeeper-Mirror", "true")
	assert.Len(t, primary.requests(), 1)
	shadow.never(t, "two gateways shadowing each other can't loop")
}

func TestMirror_RequestsFailedFastAreNotMirrored(t *testing.T) {
	checkLeaks(t)
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	shadow := newShadowBackend(t, "shadow", nil)
	m := metrics.New()
	rt := mirrorRouteTo(down.URL, mirrorSection(shadow.URL()))
	rt.CircuitBreaker = config.RouteCircuitBreaker{FailureThreshold: 1, OpenDuration: config.Duration{Duration: time.Minute},
		HalfOpenMaxRequests: 1, HalfOpenSuccessesToClose: 1, HalfOpenFailuresToReopen: 1}
	router := newMirrorRouter(t, m, rt)

	assert.Equal(t, http.StatusBadGateway, mirrorGet(router, "/x").Code)
	shadow.waitFor(t, 1) // the attempt reached the network, so it's mirrored
	require.Equal(t, "open", router.routes[0].pool.Backends()[0].Breaker().State().String())

	for range 5 {
		assert.Equal(t, http.StatusServiceUnavailable, mirrorGet(router, "/x").Code)
	}
	time.Sleep(50 * time.Millisecond)
	assert.Len(t, shadow.requests(), 1, "requests the open circuit failed fast never went anywhere, so they aren't mirrored")
	assert.Zero(t, testutil.CollectAndCount(m.MirrorDropped), "nor counted as dropped")
}

func TestMirror_CacheHitsAreNotMirroredAndShadowsAreNotCached(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	st := store.NewMemoryStore()
	t.Cleanup(func() { _ = st.Close() })
	respCache := cache.New(st)
	rt := mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL()))
	rt.Cache = config.RouteCache{Enabled: boolPtr(true), TTL: config.Duration{Duration: time.Minute}}
	router, err := NewRouter([]config.Route{rt}, noRetryProxyConfig(), nil, respCache)
	require.NoError(t, err)
	t.Cleanup(router.Close)

	miss := mirrorGet(router, "/widgets")
	assert.Equal(t, "MISS", miss.Header().Get("X-Cache"))
	shadow.waitFor(t, 1)

	for range 3 {
		hit := mirrorGet(router, "/widgets")
		assert.Equal(t, "HIT", hit.Header().Get("X-Cache"))
		assert.Equal(t, "primary", hit.Body.String(), "the cache holds the primary's response, never the shadow's")
	}
	time.Sleep(50 * time.Millisecond)
	assert.Len(t, shadow.requests(), 1, "a cache hit reaches no backend, so there's nothing to mirror")
	assert.Len(t, primary.requests(), 1)

	// A request bypassing the cache goes to the primary, and is mirrored.
	mirrorGet(router, "/widgets", cache.BypassHeader, "1")
	shadow.waitFor(t, 2)
}

func TestMirror_FaultsAreNeverAppliedToTheMirror(t *testing.T) {
	checkLeaks(t)

	t.Run("abort", func(t *testing.T) {
		primary := newShadowBackend(t, "primary", nil)
		shadow := newShadowBackend(t, "shadow", nil)
		rt := faulted(primary.URL(), config.RouteFaultConfig{
			Abort: &config.FaultAbort{Percentage: 100, Status: http.StatusServiceUnavailable},
		})
		rt.Mirror = mirrorSection(shadow.URL())
		router := faultRouter(t, []config.Route{rt}, noRetryProxyConfig(), nil, nil)

		assert.Equal(t, http.StatusServiceUnavailable, mirrorGet(router, "/x").Code)
		assert.Empty(t, primary.requests())
		shadow.never(t, "an aborted request reached no backend, so it isn't mirrored")
	})

	t.Run("delay", func(t *testing.T) {
		primary := newShadowBackend(t, "primary", nil)
		shadow := newShadowBackend(t, "shadow", nil)
		m := metrics.New()
		rt := faulted(primary.URL(), config.RouteFaultConfig{
			Delay: &config.FaultDelay{Percentage: 100, Fixed: faultDur(150 * time.Millisecond)},
		})
		rt.Mirror = mirrorSection(shadow.URL())
		rt.Mirror.Compare = &config.MirrorCompare{Enabled: true, Body: config.MirrorCompareBodyExact}
		router := faultRouter(t, []config.Route{rt}, noRetryProxyConfig(), m, nil)

		start := time.Now()
		assert.Equal(t, http.StatusOK, mirrorGet(router, "/x").Code)
		assert.GreaterOrEqual(t, time.Since(start), 150*time.Millisecond, "the primary is delayed")

		shadow.waitFor(t, 1)
		require.Eventually(t, func() bool {
			return testutil.ToFloat64(m.MirrorRequests.WithLabelValues("/", shadow.URL())) == 1
		}, 2*time.Second, 5*time.Millisecond)
		matches, mismatches, _ := router.routes[0].mirror.state.CompareCounts()
		assert.Zero(t, matches+mismatches, "a faulted primary isn't the backend's answer, so it isn't compared")
		assert.Zero(t, testutil.CollectAndCount(m.MirrorLatencyDifference))
	})
}
