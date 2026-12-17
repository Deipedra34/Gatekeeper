package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
)

// mirrorSeen is what a shadow (or primary) backend received.
type mirrorSeen struct {
	Method, Path, RawQuery, Host string
	Header                       http.Header
	Body                         string
}

// shadowBackend records every request it gets, then answers with
// respond (200 "name" by default).
type shadowBackend struct {
	srv  *httptest.Server
	name string

	mu   sync.Mutex
	seen []mirrorSeen
	hits atomic.Int32
}

func newShadowBackend(t *testing.T, name string, respond http.HandlerFunc) *shadowBackend {
	t.Helper()
	b := &shadowBackend{name: name}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		b.mu.Lock()
		b.seen = append(b.seen, mirrorSeen{
			Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Host: r.Host,
			Header: r.Header.Clone(), Body: string(body),
		})
		b.mu.Unlock()
		b.hits.Add(1)
		if respond != nil {
			respond(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, name)
	}))
	t.Cleanup(b.srv.Close)
	return b
}

func (b *shadowBackend) URL() string { return b.srv.URL }

// requests returns what the backend received so far.
func (b *shadowBackend) requests() []mirrorSeen {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]mirrorSeen(nil), b.seen...)
}

// waitFor waits until the backend has received n requests and returns
// them.
func (b *shadowBackend) waitFor(t *testing.T, n int) []mirrorSeen {
	t.Helper()
	require.Eventually(t, func() bool { return int(b.hits.Load()) >= n }, 5*time.Second, 2*time.Millisecond,
		"%s got %d requests, want %d", b.name, b.hits.Load(), n)
	return b.requests()
}

// never asserts the backend gets no request for a while.
func (b *shadowBackend) never(t *testing.T, why string) {
	t.Helper()
	time.Sleep(50 * time.Millisecond)
	require.Zero(t, b.hits.Load(), why)
}

// mirrorSection is an enabled mirror section to targets, with the
// defaults config.Load would apply, but a 2s timeout and no circuit
// breaker (a zero failure_threshold), so tests opt into one.
func mirrorSection(targets ...string) *config.RouteMirror {
	m := &config.RouteMirror{
		Enabled:       true,
		Methods:       append([]string(nil), config.DefaultMirrorMethods...),
		MaxConcurrent: config.DefaultMirrorMaxConcurrent,
		QueueSize:     config.DefaultMirrorQueueSize,
		MaxBodyBytes:  config.DefaultMirrorMaxBodyBytes,
	}
	m.Timeout.Duration = 2 * time.Second
	for _, t := range targets {
		m.Backends = append(m.Backends, config.BackendConfig{Target: t})
	}
	return m
}

// mirrorRouteTo is a "/" route to primary, mirrored as m says.
func mirrorRouteTo(primary string, m *config.RouteMirror) config.Route {
	return config.Route{PathPrefix: "/", Target: primary, Mirror: m}
}

func newMirrorRouter(t *testing.T, m *metrics.Metrics, routes ...config.Route) *Router {
	t.Helper()
	router, err := NewRouter(routes, noRetryProxyConfig(), m, nil)
	require.NoError(t, err)
	t.Cleanup(router.Close)
	return router
}

// serveMirror sends req through router and returns the response.
func serveMirror(router http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// mirrorGet sends a GET for path through router, with header pairs.
func mirrorGet(router http.Handler, path string, headers ...string) *httptest.ResponseRecorder {
	return serveMirror(router, withHeaders(httptest.NewRequest(http.MethodGet, path, nil), headers...))
}
