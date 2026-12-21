package gateway_test

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/gateway"
	"gatekeeper/internal/ratelimiter/store"
)

// discoveryBackend answers with its name after an optional delay.
type discoveryBackend struct {
	srv   *httptest.Server
	hits  atomic.Int32
	delay atomic.Int64
}

func newDiscoveryBackend(t *testing.T, name string) *discoveryBackend {
	t.Helper()
	b := &discoveryBackend{}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		b.hits.Add(1)
		time.Sleep(time.Duration(b.delay.Load()))
		_, _ = io.WriteString(w, name)
	}))
	t.Cleanup(b.srv.Close)
	return b
}

func (b *discoveryBackend) addr(t *testing.T) string {
	u, err := url.Parse(b.srv.URL)
	require.NoError(t, err)
	return u.Host
}

func writeBackends(t *testing.T, path string, bs ...*discoveryBackend) {
	t.Helper()
	var sb strings.Builder
	sb.WriteString("backends:\n")
	for _, b := range bs {
		fmt.Fprintf(&sb, "  - address: %s\n", b.addr(t))
	}
	tmp := path + ".tmp"
	require.NoError(t, os.WriteFile(tmp, []byte(sb.String()), 0o600))
	require.NoError(t, os.Rename(tmp, path))
}

// discoveryYAML has an "/a" and a "/b" route, each on a file discovery
// source, "/b"'s with the given debounce.
func discoveryYAML(fileA, fileB, debounceB string) string {
	return fmt.Sprintf(`
rate_limit:
  algorithm: token_bucket
  tiers:
    default: {requests_per_second: 1000, burst: 1000}
routes:
  - path_prefix: "/a"
    cache: {enabled: false}
    drain_timeout: 5s
    discovery:
      type: file
      file: {path: %q, debounce: 10ms}
      allowed_cidrs: ["127.0.0.0/8"]
  - path_prefix: "/b"
    cache: {enabled: false}
    discovery:
      type: file
      file: {path: %q, debounce: %s}
      allowed_cidrs: ["127.0.0.0/8"]
`, fileA, fileB, debounceB)
}

func TestGatewayDiscovery_ServesDiscoveredBackendsAndReportsMetrics(t *testing.T) {
	checkLeaks(t)
	a1, a2 := newDiscoveryBackend(t, "a1"), newDiscoveryBackend(t, "a2")
	b1 := newDiscoveryBackend(t, "b1")
	dir := t.TempDir()
	fileA, fileB := filepath.Join(dir, "a.yaml"), filepath.Join(dir, "b.yaml")
	writeBackends(t, fileA, a1, a2)
	writeBackends(t, fileB, b1)
	h := newSplitHarness(t, discoveryYAML(fileA, fileB, "10ms"))

	for range 4 {
		require.Equal(t, http.StatusOK, h.get("/a/x", "192.0.2.1:1234").Code)
	}
	assert.EqualValues(t, 2, a1.hits.Load())
	assert.EqualValues(t, 2, a2.hits.Load())
	assert.Equal(t, "b1", h.get("/b/x", "192.0.2.1:1234").Body.String())

	assert.Equal(t, 2.0, testutil.ToFloat64(h.m.DiscoveryInstances.WithLabelValues("/a", "file")))
	assert.Equal(t, 1.0, testutil.ToFloat64(h.m.DiscoveryRefreshes.WithLabelValues("/a", "file", "success")))
	assert.Equal(t, 2.0, testutil.ToFloat64(h.m.DiscoveryChanges.WithLabelValues("/a", "file", "added")))
	assert.InDelta(t, float64(time.Now().Unix()), testutil.ToFloat64(h.m.DiscoveryLastSuccess.WithLabelValues("/a", "file")), 60)
	assert.Contains(t, h.logs.String(), "discovery: route /a takes its backends from file "+fileA)

	// An emptied file is refused and counted; the backends stay.
	require.NoError(t, os.WriteFile(fileA, []byte("backends: []\n"), 0o600))
	require.Eventually(t, func() bool {
		return testutil.ToFloat64(h.m.DiscoveryEmptyRejected.WithLabelValues("/a", "file")) == 1
	}, 3*time.Second, 10*time.Millisecond)
	assert.Equal(t, http.StatusOK, h.get("/a/x", "192.0.2.1:1234").Code)

	// A refused address is counted by reason.
	require.NoError(t, os.WriteFile(fileA, []byte("backends:\n  - address: 169.254.169.254:80\n  - address: "+a1.addr(t)+"\n"), 0o600))
	require.Eventually(t, func() bool {
		return testutil.ToFloat64(h.m.DiscoveryRejectedAddresses.WithLabelValues("/a", "file", "not_allowed")) == 1
	}, 3*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool {
		return testutil.ToFloat64(h.m.DiscoveryInstances.WithLabelValues("/a", "file")) == 1
	}, 3*time.Second, 10*time.Millisecond)
	assert.Equal(t, 1.0, testutil.ToFloat64(h.m.DiscoveryChanges.WithLabelValues("/a", "file", "removed")))
	assert.Contains(t, h.logs.String(), "instances changed: -"+a2.addr(t))
}

func TestGatewayDiscovery_ReloadRecreatesOnlyChangedWatchersWithoutDroppingRequests(t *testing.T) {
	checkLeaks(t)
	a := newDiscoveryBackend(t, "a")
	b := newDiscoveryBackend(t, "b")
	dir := t.TempDir()
	fileA, fileB := filepath.Join(dir, "a.yaml"), filepath.Join(dir, "b.yaml")
	writeBackends(t, fileA, a)
	writeBackends(t, fileB, b)
	h := newSplitHarness(t, discoveryYAML(fileA, fileB, "10ms"))
	groupA, ok := h.gw.Discovery().Group("/a")
	require.True(t, ok)
	groupB, _ := h.gw.Discovery().Group("/b")

	// A slow request is in flight on /a across the reload.
	a.delay.Store(int64(300 * time.Millisecond))
	var wg sync.WaitGroup
	var slow *httptest.ResponseRecorder
	wg.Add(1)
	go func() {
		defer wg.Done()
		slow = h.get("/a/slow", "192.0.2.1:1234")
	}()
	require.Eventually(t, func() bool { return a.hits.Load() == 1 }, 2*time.Second, time.Millisecond)

	// Only /b's discovery settings change.
	h.rewrite(t, discoveryYAML(fileA, fileB, "20ms"))
	require.NoError(t, h.gw.Reload())

	sameA, _ := h.gw.Discovery().Group("/a")
	newB, _ := h.gw.Discovery().Group("/b")
	assert.Same(t, groupA, sameA, "an unchanged group keeps its watcher")
	assert.NotSame(t, groupB, newB, "a changed group gets a new one")
	assert.EqualValues(t, 1, sameA.Status().Refreshes, "and wasn't re-read")

	wg.Wait()
	assert.Equal(t, http.StatusOK, slow.Code, "the in-flight request finished")
	assert.Equal(t, "a", slow.Body.String())
	a.delay.Store(0)
	assert.Equal(t, "b", h.get("/b/x", "192.0.2.1:1234").Body.String())

	// The kept watcher still feeds the new router.
	a2 := newDiscoveryBackend(t, "a2")
	writeBackends(t, fileA, a2)
	require.Eventually(t, func() bool { return h.get("/a/x", "192.0.2.1:1234").Body.String() == "a2" }, 3*time.Second, 10*time.Millisecond)

	// Dropping the route drops its group, and its gauges.
	h.rewrite(t, strings.Split(discoveryYAML(fileA, fileB, "20ms"), `  - path_prefix: "/b"`)[0])
	require.NoError(t, h.gw.Reload())
	_, live := h.gw.Discovery().Group("/b")
	assert.False(t, live)
	assert.Equal(t, 0, testutil.CollectAndCount(h.m.DiscoveryInstances, "gatekeeper_discovery_instances")-1, "only /a's gauge is left")
}

func TestGatewayDiscovery_InvalidReloadKeepsTheRunningWatchers(t *testing.T) {
	a := newDiscoveryBackend(t, "a")
	dir := t.TempDir()
	fileA, fileB := filepath.Join(dir, "a.yaml"), filepath.Join(dir, "b.yaml")
	writeBackends(t, fileA, a)
	writeBackends(t, fileB, a)
	h := newSplitHarness(t, discoveryYAML(fileA, fileB, "10ms"))
	groupB, _ := h.gw.Discovery().Group("/b")

	h.rewrite(t, discoveryYAML(fileA, fileB, "1h")) // debounce out of range
	require.Error(t, h.gw.Reload())
	same, _ := h.gw.Discovery().Group("/b")
	assert.Same(t, groupB, same)
	assert.Equal(t, "a", h.get("/b/x", "192.0.2.1:1234").Body.String())
}

func TestGatewayDiscovery_CloseStopsEveryWatcher(t *testing.T) {
	checkLeaks(t)
	a := newDiscoveryBackend(t, "a")
	dir := t.TempDir()
	fileA, fileB := filepath.Join(dir, "a.yaml"), filepath.Join(dir, "b.yaml")
	writeBackends(t, fileA, a)
	writeBackends(t, fileB, a)
	h := newSplitHarness(t, discoveryYAML(fileA, fileB, "10ms"))
	require.Len(t, h.gw.Discovery().Groups(), 2)
	h.gw.Close()
	assert.Empty(t, h.gw.Discovery().Groups())
	// checkLeaks verifies no watcher goroutine outlived Close.
}

func TestGatewayDiscovery_KubernetesNeedsTheBuildTag(t *testing.T) {
	path := writeConfig(t, t.TempDir(), "config.yaml", `
routes:
  - path_prefix: "/k"
    discovery: {type: kubernetes, kubernetes: {service: api}}
`)
	cfg, err := config.Load(path)
	require.NoError(t, err, "the config itself is valid")
	st := store.NewMemoryStore()
	defer st.Close()
	g, err := gateway.New(cfg, path, st, nil, log.New(io.Discard, "", 0))
	if err == nil {
		g.Close()
		t.Skip("this test binary was built with Kubernetes discovery")
	}
	assert.Contains(t, err.Error(), "-tags kubernetes")
}
