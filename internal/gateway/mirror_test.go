package gateway_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
)

// mirrorShadow is a shadow backend that counts the requests it gets and
// those it finished answering, optionally held at gate first.
type mirrorShadow struct {
	srv            *httptest.Server
	got, done      atomic.Int32
	mu             sync.Mutex
	apiKeys, paths []string
	gate           chan struct{}
	release        func()
}

func newMirrorShadow(t *testing.T, hold bool) *mirrorShadow {
	t.Helper()
	s := &mirrorShadow{gate: make(chan struct{})}
	s.release = sync.OnceFunc(func() { close(s.gate) })
	if !hold {
		s.release()
	}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.apiKeys = append(s.apiKeys, r.Header.Get(testerKey))
		s.paths = append(s.paths, r.URL.Path)
		s.mu.Unlock()
		s.got.Add(1)
		<-s.gate
		_, _ = w.Write([]byte("shadow"))
		s.done.Add(1)
	}))
	t.Cleanup(s.srv.Close)
	t.Cleanup(s.release)
	return s
}

func (s *mirrorShadow) waitGot(t *testing.T, n int32) {
	t.Helper()
	require.Eventually(t, func() bool { return s.got.Load() >= n }, 5*time.Second, 2*time.Millisecond,
		"shadow got %d, want %d", s.got.Load(), n)
}

func (s *mirrorShadow) settledAt(t *testing.T, n int32) {
	t.Helper()
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, n, s.got.Load())
}

// mirrorBlock is a route's mirror section to target, with extra lines.
func mirrorBlock(target, extra string) string {
	return fmt.Sprintf(`    mirror:
      enabled: true
      backends: [{target: %q}]
%s`, target, extra)
}

func TestGatewayMirror_RejectedRequestsAreNotMirroredAndUseNoTokens(t *testing.T) {
	checkLeaks(t)
	b := newSplitBackend(t, "b")
	shadow := newMirrorShadow(t, false)
	spec := writeSpec(t, t.TempDir(), ordersSpecWithMax(10))
	h := newSplitHarness(t, validationYAML(b.srv.URL, spec, 3, mirrorBlock(shadow.srv.URL, ""),
		`access_control: {mode: denylist, deny: ["198.51.100.7"]}`))

	assert.Equal(t, http.StatusUnauthorized, h.send(http.MethodGet, "/api/orders", "").Code)
	denied := httptest.NewRequest(http.MethodGet, "/api/orders", nil)
	denied.RemoteAddr = "198.51.100.7:1"
	denied.Header.Set(testerKey, "tester")
	rec := httptest.NewRecorder()
	h.gw.ServeHTTP(rec, denied)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	shadow.settledAt(t, 0)

	assert.Equal(t, http.StatusBadRequest, h.send(http.MethodGet, "/api/orders?limit=99", "", testerKey, "tester").Code)
	shadow.settledAt(t, 0)

	// The burst is 3 and the invalid request used one: two more pass,
	// mirroring them uses no tokens of the client's, and the next is
	// limited — and not mirrored.
	for range 2 {
		assert.Equal(t, http.StatusOK, h.send(http.MethodGet, "/api/orders?limit=1", "", testerKey, "tester").Code)
	}
	shadow.waitGot(t, 2)
	assert.Equal(t, http.StatusTooManyRequests, h.send(http.MethodGet, "/api/orders?limit=1", "", testerKey, "tester").Code)
	shadow.settledAt(t, 2)

	shadow.mu.Lock()
	defer shadow.mu.Unlock()
	assert.Equal(t, []string{"", ""}, shadow.apiKeys, "the client's API key never reaches the shadow")
	assert.Equal(t, []string{"/orders", "/orders"}, shadow.paths, "the shadow gets the request as forwarded, prefix stripped")
}

// mirrorYAML is a gateway with "/" proxied to target and mirrored as
// block says.
func mirrorYAML(target, block string) string {
	return fmt.Sprintf(`
auth: {enabled: false}
rate_limit:
  scope: ip
  tiers:
    default: {requests_per_second: 1000, burst: 1000}
metrics: {enabled: true, path: "/metrics"}
routes:
  - path_prefix: "/"
    target: %q
    cache: {enabled: false}
%s`, target, block)
}

func TestGatewayMirror_ReloadKeepsMirroredRequestsInFlight(t *testing.T) {
	checkLeaks(t)
	b := newSplitBackend(t, "b")
	shadow := newMirrorShadow(t, true)
	h := newSplitHarness(t, mirrorYAML(b.srv.URL, mirrorBlock(shadow.srv.URL, "")))

	require.Equal(t, http.StatusOK, h.get("/one", "10.0.0.1:1").Code)
	shadow.waitGot(t, 1)

	// Reload twice: once unchanged, once with new mirror settings that
	// replace the worker pool.
	require.NoError(t, h.gw.Reload())
	h.rewrite(t, mirrorYAML(b.srv.URL, mirrorBlock(shadow.srv.URL, "      max_concurrent: 2\n      queue_size: 8\n")))
	require.NoError(t, h.gw.Reload())

	require.Equal(t, http.StatusOK, h.get("/two", "10.0.0.1:1").Code)
	shadow.waitGot(t, 2)
	shadow.release()
	require.Eventually(t, func() bool { return shadow.done.Load() == 2 }, 5*time.Second, 2*time.Millisecond,
		"the request mirrored before the reloads finished too")
	assert.Zero(t, testutil.CollectAndCount(h.m.MirrorDropped))
	assert.Zero(t, testutil.CollectAndCount(h.m.MirrorFailures))
	st, ok := h.gw.MirrorRoute("/")
	require.True(t, ok)
	assert.Equal(t, 8, st.Pool().Capacity(), "the new settings are live")
}

func TestGatewayMirror_ShutdownDrainsMirroredRequests(t *testing.T) {
	checkLeaks(t)
	b := newSplitBackend(t, "b")
	shadow := newMirrorShadow(t, true)
	h := newSplitHarness(t, mirrorYAML(b.srv.URL, mirrorBlock(shadow.srv.URL, "")))

	for range 3 {
		require.Equal(t, http.StatusOK, h.get("/x", "10.0.0.1:1").Code)
	}
	shadow.waitGot(t, 3)
	go func() {
		time.Sleep(100 * time.Millisecond)
		shadow.release()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, h.gw.ShutdownMirrors(ctx))
	assert.Equal(t, int32(3), shadow.done.Load(), "shutdown waited for the mirrored requests in flight")

	require.Equal(t, http.StatusOK, h.get("/x", "10.0.0.1:1").Code, "the client is served all the same")
	shadow.settledAt(t, 3)
	assert.Equal(t, 1.0, testutil.ToFloat64(h.m.MirrorDropped.WithLabelValues("/", "shutdown")))
}

func TestGatewayMirror_ShutdownGivesUpOnItsDeadline(t *testing.T) {
	checkLeaks(t)
	b := newSplitBackend(t, "b")
	shadow := newMirrorShadow(t, true)
	h := newSplitHarness(t, mirrorYAML(b.srv.URL, mirrorBlock(shadow.srv.URL, "      timeout: 1m\n")))
	require.Equal(t, http.StatusOK, h.get("/x", "10.0.0.1:1").Code)
	shadow.waitGot(t, 1)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	assert.Error(t, h.gw.ShutdownMirrors(ctx))
	assert.Less(t, time.Since(start), 2*time.Second, "a stuck shadow can't hold shutdown up past its deadline")
}

func TestGatewayMirror_UnsafeMethodsWarnAtStartupAndReload(t *testing.T) {
	checkLeaks(t)
	b := newSplitBackend(t, "b")
	shadow := newMirrorShadow(t, false)
	unsafe := mirrorBlock(shadow.srv.URL, "      methods: [GET, POST, DELETE]\n      allow_unsafe_methods: true\n")
	h := newSplitHarness(t, mirrorYAML(b.srv.URL, unsafe))

	warning := "mirror: WARNING: route / mirrors POST, DELETE requests (allow_unsafe_methods: true). Every one of them is REPLAYED on " + shadow.srv.URL
	assert.Equal(t, 1, strings.Count(h.logs.String(), warning))
	assert.Contains(t, h.logs.String(), "mirror: route / mirrors 100% of GET, POST, DELETE requests to "+shadow.srv.URL)

	require.NoError(t, h.gw.Reload())
	assert.Equal(t, 2, strings.Count(h.logs.String(), warning), "every reload warns again")

	h.rewrite(t, mirrorYAML(b.srv.URL, mirrorBlock(shadow.srv.URL, "")))
	require.NoError(t, h.gw.Reload())
	assert.Equal(t, 2, strings.Count(h.logs.String(), warning), "safe methods only: no warning")
}

func TestGatewayMirror_UnsafeMethodsNeedTheOptIn(t *testing.T) {
	b := newSplitBackend(t, "b")
	path := writeConfig(t, t.TempDir(), "config.yaml",
		mirrorYAML(b.srv.URL, mirrorBlock("http://127.0.0.1:9", "      methods: [GET, POST]\n")))
	_, err := config.Load(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "allow_unsafe_methods")
}

func TestGatewayMirror_RoutesWithoutMirrorLogNothing(t *testing.T) {
	checkLeaks(t)
	b := newSplitBackend(t, "b")
	h := newSplitHarness(t, mirrorYAML(b.srv.URL, ""))
	require.Equal(t, http.StatusOK, h.get("/x", "10.0.0.1:1").Code)
	assert.NotContains(t, h.logs.String(), "mirror")
	_, ok := h.gw.MirrorRoute("/")
	assert.False(t, ok)
}
