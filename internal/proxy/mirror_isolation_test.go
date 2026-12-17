package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/lb"
	"gatekeeper/internal/metrics"
)

func TestMirror_PrimaryUnaffectedBySlowShadow(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	release := make(chan struct{})
	shadow := newShadowBackend(t, "shadow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	m := metrics.New()
	section := mirrorSection(shadow.URL())
	section.Timeout.Duration = 100 * time.Millisecond
	router := newMirrorRouter(t, m, mirrorRouteTo(primary.URL(), section))

	start := time.Now()
	rec := mirrorGet(router, "/orders")
	assert.Less(t, time.Since(start), 80*time.Millisecond, "the client never waits for the mirror")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "primary", rec.Body.String())

	shadow.waitFor(t, 1)
	require.Eventually(t, func() bool {
		return testutil.ToFloat64(m.MirrorFailures.WithLabelValues("/", shadow.URL(), "timeout")) == 1
	}, 2*time.Second, 5*time.Millisecond, "the mirror's own timeout ended it")
}

func TestMirror_PrimaryUnaffectedByShadowDown(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()
	m := metrics.New()
	router := newMirrorRouter(t, m, mirrorRouteTo(primary.URL(), mirrorSection(downURL)))

	for range 3 {
		rec := mirrorGet(router, "/orders")
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "primary", rec.Body.String())
	}
	require.Eventually(t, func() bool {
		return testutil.ToFloat64(m.MirrorFailures.WithLabelValues("/", downURL, "error")) == 3
	}, 2*time.Second, 5*time.Millisecond)
	assert.EqualValues(t, 3, primary.hits.Load())
}

func TestMirror_PrimaryUnaffectedByShadowErrors(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Shadow", "leak?")
		http.Error(w, "shadow broke", http.StatusInternalServerError)
	})
	m := metrics.New()
	router := newMirrorRouter(t, m, mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL())))

	rec := mirrorGet(router, "/orders")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "primary", rec.Body.String())
	assert.Empty(t, rec.Header().Get("X-Shadow"), "nothing of the shadow's response reaches the client")
	require.Eventually(t, func() bool {
		return testutil.ToFloat64(m.MirrorResponses.WithLabelValues("/", shadow.URL(), "500")) == 1
	}, 2*time.Second, 5*time.Millisecond)
}

// panickingTransport panics on every request.
type panickingTransport struct{}

func (panickingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic("shadow transport exploded")
}

func TestMirror_PrimaryUnaffectedByPanickingMirror(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	m := metrics.New()
	router := newMirrorRouter(t, m, mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL())))
	b := router.routes[0].mirror.shadows.Backends()[0]
	b.Settings().Transport = panickingTransport{}

	for range 3 {
		rec := mirrorGet(router, "/orders")
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "primary", rec.Body.String())
	}
	pool := router.routes[0].mirror.state.Pool()
	require.Eventually(t, func() bool { return pool.Panics() == 3 }, 2*time.Second, 5*time.Millisecond,
		"every panic was contained by the worker")
	assert.Equal(t, 3.0, testutil.ToFloat64(m.MirrorFailures.WithLabelValues("/", shadow.URL(), "panic")))
	assert.Zero(t, shadow.hits.Load())
}

func TestMirror_FullQueueDropsWithoutBlockingThePrimary(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	release := make(chan struct{})
	shadow := newShadowBackend(t, "shadow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	m := metrics.New()
	section := mirrorSection(shadow.URL())
	section.MaxConcurrent, section.QueueSize = 1, 1
	router := newMirrorRouter(t, m, mirrorRouteTo(primary.URL(), section))

	mirrorGet(router, "/first")
	shadow.waitFor(t, 1) // the only worker is now stuck on the shadow

	start := time.Now()
	for range 20 {
		rec := mirrorGet(router, "/more")
		require.Equal(t, http.StatusOK, rec.Code)
	}
	assert.Less(t, time.Since(start), time.Second, "a full mirror queue never slows the primary path")
	// One queued behind the stuck worker; the other 19 dropped.
	assert.Equal(t, 19.0, testutil.ToFloat64(m.MirrorDropped.WithLabelValues("/", mirrorDropQueueFull)))
	assert.EqualValues(t, 21, primary.hits.Load())

	unblock()
	shadow.waitFor(t, 2)
}

func TestMirror_ClientCancellationDoesNotCancelTheMirror(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadowCtxErr := make(chan error, 1)
	shadow := newShadowBackend(t, "shadow", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		shadowCtxErr <- r.Context().Err()
	})
	m := metrics.New()
	router := newMirrorRouter(t, m, mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL())))

	ctx, cancel := context.WithCancel(context.Background())
	rec := serveMirror(router, httptest.NewRequest(http.MethodGet, "/orders", nil).WithContext(ctx))
	cancel() // the client's request is over, as after every response
	require.Equal(t, http.StatusOK, rec.Code)

	select {
	case err := <-shadowCtxErr:
		assert.NoError(t, err, "the mirrored request ran to completion")
	case <-time.After(3 * time.Second):
		t.Fatal("the shadow never answered")
	}
	require.Eventually(t, func() bool {
		return testutil.ToFloat64(m.MirrorResponses.WithLabelValues("/", shadow.URL(), "200")) == 1
	}, 2*time.Second, 5*time.Millisecond)
}

func TestMirror_ShadowBackendsStayOutOfTheBackendRegistry(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	reg := lb.NewRegistry()
	router, err := NewRouter([]config.Route{mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL()))}, noRetryProxyConfig(), nil, nil, WithBackendRegistry(reg))
	require.NoError(t, err)
	t.Cleanup(router.Close)
	for _, b := range reg.Backends() {
		assert.NotEqual(t, shadow.URL(), b.Label(), "shadow backends get no health checks or per-backend series")
	}
	assert.Len(t, reg.Backends(), 1)
}
