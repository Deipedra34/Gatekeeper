package proxy

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
)

func TestMirror_MetricsPerRouteAndShadow(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	ok := newShadowBackend(t, "ok", nil)
	bad := newShadowBackend(t, "bad", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	m := metrics.New()
	section := mirrorSection(ok.URL(), bad.URL())
	section.CircuitBreaker = config.RouteCircuitBreaker{FailureThreshold: 100, OpenDuration: config.Duration{Duration: time.Minute},
		HalfOpenMaxRequests: 1, HalfOpenSuccessesToClose: 1, HalfOpenFailuresToReopen: 1}
	router := newMirrorRouter(t, m, mirrorRouteTo(primary.URL(), section))

	for range 4 {
		mirrorGet(router, "/x") // round robin: ok, bad, ok, bad
	}
	ok.waitFor(t, 2)
	bad.waitFor(t, 2)
	require.Eventually(t, func() bool {
		return testutil.CollectAndCount(m.MirrorRequests) == 2 &&
			testutil.ToFloat64(m.MirrorRequests.WithLabelValues("/", bad.URL())) == 2 &&
			testutil.ToFloat64(m.MirrorRequests.WithLabelValues("/", ok.URL())) == 2
	}, 2*time.Second, 2*time.Millisecond)
	require.Eventually(t, func() bool {
		return testutil.ToFloat64(m.MirrorResponses.WithLabelValues("/", bad.URL(), "500")) == 2
	}, 2*time.Second, 2*time.Millisecond)

	assert.Equal(t, 2.0, testutil.ToFloat64(m.MirrorResponses.WithLabelValues("/", ok.URL(), "200")))
	assert.Equal(t, 2, testutil.CollectAndCount(m.MirrorDuration), "a latency histogram per shadow")
	assert.Zero(t, testutil.CollectAndCount(m.MirrorFailures), "a 5xx is a response, not a transport failure")

	body := scrape(t, m)
	for _, want := range []string{
		`gatekeeper_mirror_queue_depth{route="/"} 0`,
		`gatekeeper_mirror_in_flight{route="/"} 0`,
		`gatekeeper_mirror_auto_disabled{route="/"} 0`,
		fmt.Sprintf(`gatekeeper_mirror_circuit_breaker_state{backend=%q,route="/"} 0`, ok.URL()),
		fmt.Sprintf(`gatekeeper_mirror_requests_total{backend=%q,route="/"} 2`, bad.URL()),
		fmt.Sprintf(`gatekeeper_mirror_responses_total{backend=%q,code="500",route="/"} 2`, bad.URL()),
		`gatekeeper_mirror_duration_seconds_bucket{`,
	} {
		assert.Contains(t, body, want)
	}
	assert.NotContains(t, body, "gatekeeper_backend_requests_total{backend=\""+ok.URL(), "shadows aren't route backends")
}

func TestMirror_QueueDepthAndInFlightGauges(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	gate := make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	shadow := newShadowBackend(t, "shadow", func(http.ResponseWriter, *http.Request) { <-gate })
	t.Cleanup(release)
	m := metrics.New()
	section := mirrorSection(shadow.URL())
	section.MaxConcurrent, section.QueueSize = 2, 10
	router := newMirrorRouter(t, m, mirrorRouteTo(primary.URL(), section))

	for range 5 {
		mirrorGet(router, "/x")
	}
	shadow.waitFor(t, 2)
	body := scrape(t, m)
	assert.Contains(t, body, `gatekeeper_mirror_in_flight{route="/"} 2`)
	assert.Contains(t, body, `gatekeeper_mirror_queue_depth{route="/"} 3`)

	release()
	shadow.waitFor(t, 5)
	require.Eventually(t, func() bool {
		return strings.Contains(scrape(t, m), `gatekeeper_mirror_in_flight{route="/"} 0`)
	}, 2*time.Second, 5*time.Millisecond)
	assert.Contains(t, scrape(t, m), `gatekeeper_mirror_queue_depth{route="/"} 0`)
}

func TestMirror_NoMirrorSeriesWithoutMirroring(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	m := metrics.New()
	router := newMirrorRouter(t, m, config.Route{PathPrefix: "/", Target: primary.URL()})
	mirrorGet(router, "/x")
	assert.NotContains(t, scrape(t, m), "gatekeeper_mirror_")
}
