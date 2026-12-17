package proxy

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
)

func TestMirror_ShadowHasACircuitBreakerOfItsOwn(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	var failing atomic.Bool
	failing.Store(true)
	shadow := newShadowBackend(t, "shadow", func(w http.ResponseWriter, _ *http.Request) {
		if failing.Load() {
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	m := metrics.New()
	section := mirrorSection(shadow.URL())
	section.CircuitBreaker = config.RouteCircuitBreaker{FailureThreshold: 2, OpenDuration: config.Duration{Duration: 200 * time.Millisecond},
		HalfOpenMaxRequests: 1, HalfOpenSuccessesToClose: 1, HalfOpenFailuresToReopen: 1}
	rt := mirrorRouteTo(primary.URL(), section)
	rt.CircuitBreaker = config.RouteCircuitBreaker{FailureThreshold: 1, OpenDuration: config.Duration{Duration: time.Minute},
		HalfOpenMaxRequests: 1, HalfOpenSuccessesToClose: 1, HalfOpenFailuresToReopen: 1}
	router := newMirrorRouter(t, m, rt)

	shadowCB := router.routes[0].mirror.shadows.Backends()[0].Breaker()
	primaryCB := router.routes[0].pool.Backends()[0].Breaker()
	require.NotNil(t, shadowCB)
	require.NotSame(t, primaryCB, shadowCB)

	for i := 1; i <= 2; i++ {
		require.Equal(t, http.StatusOK, mirrorGet(router, "/x").Code)
		shadow.waitFor(t, i)
	}
	require.Eventually(t, func() bool { return shadowCB.State().String() == "open" }, 2*time.Second, 2*time.Millisecond)
	assert.Equal(t, "closed", primaryCB.State().String(), "the shadow's failures never reach the primary's breaker")

	for range 5 {
		require.Equal(t, http.StatusOK, mirrorGet(router, "/x").Code, "the client never sees the shadow's breaker")
	}
	require.Eventually(t, func() bool {
		return testutil.ToFloat64(m.MirrorDropped.WithLabelValues("/", mirrorDropCircuitOpen)) == 5
	}, 2*time.Second, 5*time.Millisecond)
	assert.Equal(t, int32(2), shadow.hits.Load(), "nothing goes to a shadow whose circuit is open")

	// After open_duration a trial request goes through and, succeeding,
	// closes the circuit.
	failing.Store(false)
	time.Sleep(250 * time.Millisecond)
	mirrorGet(router, "/x")
	shadow.waitFor(t, 3)
	require.Eventually(t, func() bool { return shadowCB.State().String() == "closed" }, 2*time.Second, 2*time.Millisecond)
	mirrorGet(router, "/x")
	shadow.waitFor(t, 4)
	assert.Equal(t, "closed", primaryCB.State().String())
}

func TestMirror_NoBreakerWhenThresholdIsZero(t *testing.T) {
	checkLeaks(t)
	shadow := newShadowBackend(t, "shadow", nil)
	router := newMirrorRouter(t, nil, mirrorRouteTo(shadow.URL(), mirrorSection("http://127.0.0.1:1")))
	assert.Nil(t, router.routes[0].mirror.shadows.Backends()[0].Breaker())
}
