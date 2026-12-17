package proxy

import (
	"log"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/mirror"
)

// loggedMirrorRouter builds a router over routes whose mirror hub logs to
// the returned buffer.
func loggedMirrorRouter(t *testing.T, m *metrics.Metrics, routes ...config.Route) (*Router, *syncBuffer) {
	t.Helper()
	var buf syncBuffer
	hub := mirror.NewHub(log.New(&buf, "", 0))
	t.Cleanup(hub.Close)
	if m != nil {
		m.SetMirrorSource(hub.States)
	}
	router, err := NewRouter(routes, noRetryProxyConfig(), m, nil, WithMirrorHub(hub))
	require.NoError(t, err)
	t.Cleanup(router.Close)
	return router, &buf
}

func TestMirror_AutoDisablePausesAFailingShadowAndResumes(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	var failing atomic.Bool
	failing.Store(true)
	shadow := newShadowBackend(t, "shadow", func(w http.ResponseWriter, _ *http.Request) {
		if failing.Load() {
			w.WriteHeader(http.StatusBadGateway)
		}
	})
	m := metrics.New()
	section := mirrorSection(shadow.URL())
	section.AutoDisable = &config.MirrorAutoDisable{
		Enabled: true, ErrorRatePercent: 50, DropRatePercent: 50, MinRequests: 4,
		Window: config.Duration{Duration: time.Minute}, Cooldown: config.Duration{Duration: 300 * time.Millisecond},
	}
	router, logs := loggedMirrorRouter(t, m, mirrorRouteTo(primary.URL(), section))
	guard := router.routes[0].mirror.state.Guard()

	for i := 1; i <= 4; i++ {
		require.Equal(t, http.StatusOK, mirrorGet(router, "/x").Code)
		shadow.waitFor(t, i)
	}
	require.Eventually(t, guard.Paused, 2*time.Second, 2*time.Millisecond, "4 failures out of 4 trip the error rate")
	assert.Contains(t, logs.String(), "mirror: WARNING: route /: mirroring paused for 300ms: the error rate of mirrored requests reached its auto_disable threshold")
	assert.Contains(t, scrape(t, m), `gatekeeper_mirror_auto_disabled{route="/"} 1`)

	for range 3 {
		require.Equal(t, http.StatusOK, mirrorGet(router, "/x").Code, "the client never notices")
	}
	assert.Equal(t, 3.0, testutil.ToFloat64(m.MirrorDropped.WithLabelValues("/", mirrorDropAutoDisabled)))
	time.Sleep(30 * time.Millisecond)
	assert.Equal(t, int32(4), shadow.hits.Load(), "nothing is mirrored while paused")

	failing.Store(false)
	time.Sleep(350 * time.Millisecond)
	mirrorGet(router, "/x")
	shadow.waitFor(t, 5)
	assert.False(t, guard.Paused())
	assert.Contains(t, logs.String(), "mirror: route /: mirroring resumed after the auto_disable cooldown")
	assert.Contains(t, scrape(t, m), `gatekeeper_mirror_auto_disabled{route="/"} 0`)
}

func TestMirror_AutoDisableOnTheDropRate(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	release := make(chan struct{})
	shadow := newShadowBackend(t, "shadow", func(http.ResponseWriter, *http.Request) { <-release })
	t.Cleanup(func() { close(release) })
	m := metrics.New()
	section := mirrorSection(shadow.URL())
	section.MaxConcurrent, section.QueueSize = 1, 1
	section.AutoDisable = &config.MirrorAutoDisable{
		Enabled: true, ErrorRatePercent: 100, DropRatePercent: 50, MinRequests: 4,
		Window: config.Duration{Duration: time.Minute}, Cooldown: config.Duration{Duration: time.Minute},
	}
	router, logs := loggedMirrorRouter(t, m, mirrorRouteTo(primary.URL(), section))

	mirrorGet(router, "/x")
	shadow.waitFor(t, 1) // the one worker is now stuck
	for range 3 {
		mirrorGet(router, "/x") // one queued, then two dropped
	}
	assert.True(t, router.routes[0].mirror.state.Guard().Paused(), "queued 2, dropped 2 of 4: the drop rate trips")
	assert.Equal(t, 2.0, testutil.ToFloat64(m.MirrorDropped.WithLabelValues("/", mirrorDropQueueFull)))
	assert.Contains(t, logs.String(), "the queue drop rate of mirrored requests reached its auto_disable threshold")

	mirrorGet(router, "/x")
	assert.Equal(t, 1.0, testutil.ToFloat64(m.MirrorDropped.WithLabelValues("/", mirrorDropAutoDisabled)))
}

func TestMirror_NoGuardWithoutAutoDisable(t *testing.T) {
	checkLeaks(t)
	shadow := newShadowBackend(t, "shadow", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	primary := newShadowBackend(t, "primary", nil)
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL())))
	assert.Nil(t, router.routes[0].mirror.state.Guard())
	for range 30 {
		mirrorGet(router, "/x")
	}
	shadow.waitFor(t, 30)
}
