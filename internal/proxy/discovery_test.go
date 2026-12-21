package proxy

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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/discovery"
	"gatekeeper/internal/lb"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/tracing"
)

// hostPort is the "ip:port" an httptest server listens on.
func hostPort(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	require.NoError(t, err)
	return u.Host
}

// backendsFile is a file discovery source's file, rewritten by set.
type backendsFile struct {
	t    *testing.T
	path string
}

func newBackendsFile(t *testing.T) *backendsFile {
	return &backendsFile{t: t, path: filepath.Join(t.TempDir(), "backends.yaml")}
}

// set lists urls in the file, replacing it atomically.
func (f *backendsFile) set(urls ...string) {
	f.t.Helper()
	var b strings.Builder
	b.WriteString("backends:\n")
	for _, u := range urls {
		fmt.Fprintf(&b, "  - address: %s\n", hostPort(f.t, u))
	}
	tmp := f.path + ".tmp"
	require.NoError(f.t, os.WriteFile(tmp, []byte(b.String()), 0o600))
	require.NoError(f.t, os.Rename(tmp, f.path))
}

// fileDiscovery is a file discovery section for f, allowing the
// loopback addresses httptest servers listen on.
func fileDiscovery(f *backendsFile) *config.DiscoveryConfig {
	return &config.DiscoveryConfig{
		Type:            config.DiscoveryFile,
		File:            &config.FileDiscovery{Path: f.path, Debounce: config.Duration{Duration: 10 * time.Millisecond}},
		RefreshInterval: config.Duration{Duration: time.Second},
		MaxInstances:    100,
		AllowedCIDRs:    []string{"127.0.0.0/8"},
	}
}

func newDiscoveryRouter(t *testing.T, m *metrics.Metrics, opts []Option, routes ...config.Route) *Router {
	t.Helper()
	router, err := NewRouter(routes, noRetryProxyConfig(), m, nil, opts...)
	require.NoError(t, err)
	t.Cleanup(router.Close)
	return router
}

// servedBy sends n requests and counts the backends that answered.
func servedBy(router http.Handler, n int) map[string]int {
	out := map[string]int{}
	for range n {
		rec := get(router, "/x")
		if rec.Code != http.StatusOK {
			out[fmt.Sprintf("status %d", rec.Code)]++
			continue
		}
		out[strings.Fields(rec.Body.String())[0]]++
	}
	return out
}

func TestDiscovery_RouteFollowsDiscoveredInstances(t *testing.T) {
	checkLeaks(t)
	a, b, c := newNamed(t, "a"), newNamed(t, "b"), newNamed(t, "c")
	f := newBackendsFile(t)
	f.set(a.srv.URL, b.srv.URL)
	off := false
	router := newDiscoveryRouter(t, nil, nil, config.Route{
		PathPrefix: "/", Discovery: fileDiscovery(f), LBStrategy: config.LBRoundRobin,
		PassiveHealthCheck: config.PassiveHealthConfig{Enabled: &off},
		DrainTimeout:       config.Duration{Duration: 5 * time.Second},
	})

	assert.Equal(t, map[string]int{"a": 5, "b": 5}, servedBy(router, 10), "the first set is in place before the first request")

	f.set(a.srv.URL, b.srv.URL, c.srv.URL)
	require.Eventually(t, func() bool { return servedBy(router, 3)["c"] > 0 }, 3*time.Second, 10*time.Millisecond, "an added instance gets traffic")

	// Removing an instance drains it: a slow request already on it finishes.
	a.delay.Store(int64(300 * time.Millisecond))
	var wg sync.WaitGroup
	var slow *httptest.ResponseRecorder
	hitsBefore := a.hits.Load()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			rec := get(router, "/x")
			if strings.HasPrefix(rec.Body.String(), "a ") {
				slow = rec
				return
			}
		}
	}()
	require.Eventually(t, func() bool { return a.hits.Load() > hitsBefore }, 2*time.Second, time.Millisecond)
	f.set(b.srv.URL, c.srv.URL)
	require.Eventually(t, func() bool {
		for _, be := range router.routes[0].pool.Backends() {
			if be.Target().Host == hostPort(t, a.srv.URL) {
				return false
			}
		}
		return true
	}, 3*time.Second, 5*time.Millisecond, "the removed instance leaves the pool")
	wg.Wait()
	assert.Equal(t, http.StatusOK, slow.Code, "the in-flight request on the removed instance finished")
	a.delay.Store(0)
	counts := servedBy(router, 10)
	assert.Zero(t, counts["a"], "no new traffic to a removed instance")
	assert.Equal(t, 10, counts["b"]+counts["c"])
}

func TestDiscovery_HealthChecksAndBreakersApplyToDiscoveredBackends(t *testing.T) {
	a, b := newNamed(t, "a"), newNamed(t, "b")
	f := newBackendsFile(t)
	f.set(a.srv.URL, b.srv.URL)
	off := false
	m := metrics.New()
	router := newDiscoveryRouter(t, m, nil, config.Route{
		PathPrefix: "/", Discovery: fileDiscovery(f), LBStrategy: config.LBRoundRobin,
		PassiveHealthCheck: config.PassiveHealthConfig{Enabled: &off},
		HealthCheck: config.HealthCheckConfig{Enabled: true, Interval: config.Duration{Duration: 20 * time.Millisecond},
			Timeout: config.Duration{Duration: 50 * time.Millisecond}, UnhealthyThreshold: 1, HealthyThreshold: 1}.WithDefaults(),
		CircuitBreaker: config.RouteCircuitBreaker{FailureThreshold: 2, OpenDuration: config.Duration{Duration: time.Minute},
			HalfOpenMaxRequests: 1, HalfOpenSuccessesToClose: 1, HalfOpenFailuresToReopen: 1},
	})

	// Active health checks take a failing discovered backend out.
	a.health.Store(http.StatusServiceUnavailable)
	require.Eventually(t, func() bool { return servedBy(router, 4)["a"] == 0 }, 2*time.Second, 10*time.Millisecond)
	a.health.Store(0)
	require.Eventually(t, func() bool { return servedBy(router, 4)["a"] > 0 }, 2*time.Second, 10*time.Millisecond)

	// Each discovered backend has its own circuit breaker.
	b.status.Store(http.StatusInternalServerError)
	for range 6 {
		get(router, "/x")
	}
	var bBackend, aBackend *lb.Backend
	for _, be := range router.routes[0].pool.Backends() {
		switch be.Target().Host {
		case hostPort(t, a.srv.URL):
			aBackend = be
		case hostPort(t, b.srv.URL):
			bBackend = be
		}
	}
	require.NotNil(t, bBackend.Breaker())
	assert.Equal(t, "open", bBackend.Breaker().State().String())
	assert.Equal(t, "closed", aBackend.Breaker().State().String(), "a's breaker isn't b's")
	assert.Equal(t, map[string]int{"a": 6}, servedBy(router, 6), "b's open circuit sends everything to a")

	// Discovered backends show up in the per-backend metrics.
	out := scrape(t, m)
	assert.Contains(t, out, hostPort(t, a.srv.URL))
	assert.Contains(t, out, hostPort(t, b.srv.URL))
}

func TestDiscovery_SourceTagsBackendSpans(t *testing.T) {
	a := newNamed(t, "a")
	f := newBackendsFile(t)
	f.set(a.srv.URL)
	router := newDiscoveryRouter(t, nil, nil, config.Route{PathPrefix: "/", Discovery: fileDiscovery(f)})
	handler, sr := tracedRouter(t, router)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	span := spanNamed(sr.Ended(), tracing.SpanBackendAttempt)
	require.NotNil(t, span)
	assert.Equal(t, config.DiscoveryFile, attrsOf(span)[tracing.AttrDiscoverySource])

	static := newDiscoveryRouter(t, nil, nil, config.Route{PathPrefix: "/", Target: a.srv.URL})
	handler, sr = tracedRouter(t, static)
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x", nil))
	span = spanNamed(sr.Ended(), tracing.SpanBackendAttempt)
	require.NotNil(t, span)
	_, tagged := attrsOf(span)[tracing.AttrDiscoverySource]
	assert.False(t, tagged, "configured backends carry no discovery source")
}

func TestDiscovery_FallbackToStaticWhileTheSourceFails(t *testing.T) {
	static, found := newNamed(t, "static"), newNamed(t, "found")
	f := newBackendsFile(t) // not written yet: the source fails
	d := fileDiscovery(f)
	d.FallbackToStatic = true
	router := newDiscoveryRouter(t, nil, nil, config.Route{
		PathPrefix: "/", Discovery: d, Backends: []config.BackendConfig{{Target: static.srv.URL}},
	})
	assert.Equal(t, map[string]int{"static": 3}, servedBy(router, 3))

	f.set(found.srv.URL)
	require.Eventually(t, func() bool {
		got := servedBy(router, 3)
		return got["found"] == 3
	}, 3*time.Second, 10*time.Millisecond, "discovered instances replace the static ones")
}

func TestDiscovery_BlockedAddressesNeverGetTraffic(t *testing.T) {
	a := newNamed(t, "a")
	f := newBackendsFile(t)
	f.set(a.srv.URL) // 127.0.0.1: blocked unless allowed
	d := fileDiscovery(f)
	d.AllowedCIDRs = nil
	router := newDiscoveryRouter(t, nil, nil, config.Route{PathPrefix: "/", Discovery: d})
	assert.Equal(t, map[string]int{"status 503": 2}, servedBy(router, 2))
	assert.Zero(t, a.hits.Load())
}

func TestDiscovery_SplitVariantsAndMirrorsUseTheirOwnGroups(t *testing.T) {
	stable, canary := newNamed(t, "stable"), newNamed(t, "canary")
	shadow := newShadowBackend(t, "shadow", nil)
	canaryFile, shadowFile := newBackendsFile(t), newBackendsFile(t)
	canaryFile.set(canary.srv.URL)
	shadowFile.set(shadow.URL())
	m := mirrorSection()
	m.Discovery = fileDiscovery(shadowFile)
	manager := discovery.NewManager(log.New(io.Discard, "", 0))
	defer manager.Close()
	router := newDiscoveryRouter(t, nil, []Option{WithDiscovery(manager)}, config.Route{
		PathPrefix: "/",
		TrafficSplit: &config.TrafficSplitConfig{Variants: []config.VariantConfig{
			{Name: "stable", Weight: 0, Target: stable.srv.URL},
			{Name: "canary", Weight: 100, Discovery: fileDiscovery(canaryFile)},
		}},
		Mirror: m,
	})
	var names []string
	for _, g := range manager.Groups() {
		names = append(names, g.Name())
	}
	assert.Equal(t, []string{"/#mirror", "/#variant=canary"}, names)

	assert.Equal(t, map[string]int{"canary": 2}, servedBy(router, 2))
	shadow.waitFor(t, 2)
}

func TestDiscovery_StaticRoutesAreUntouched(t *testing.T) {
	a := newNamed(t, "a")
	manager := discovery.NewManager(log.New(io.Discard, "", 0))
	defer manager.Close()
	router := newDiscoveryRouter(t, nil, []Option{WithDiscovery(manager)},
		config.Route{PathPrefix: "/", Backends: backendList(a)})
	assert.Empty(t, manager.Groups(), "no discovery group for a route without discovery")
	assert.Empty(t, router.dynamic, "and nothing follows one")
	assert.Equal(t, map[string]int{"a": 3}, servedBy(router, 3))
}

func TestDiscovery_ReloadKeepsUnchangedGroupsAndBackends(t *testing.T) {
	checkLeaks(t)
	a, b := newNamed(t, "a"), newNamed(t, "b")
	f := newBackendsFile(t)
	f.set(a.srv.URL)
	manager := discovery.NewManager(log.New(io.Discard, "", 0))
	defer manager.Close()
	rt := config.Route{PathPrefix: "/", Discovery: fileDiscovery(f)}
	r1, err := NewRouter([]config.Route{rt}, noRetryProxyConfig(), nil, nil, WithDiscovery(manager))
	require.NoError(t, err)
	g1, _ := manager.Group("/")
	b1 := r1.routes[0].pool.Backends()[0]

	// The same discovery settings: same group, same backend (its health
	// and breaker kept); the route's other settings may change.
	rt.LBStrategy = config.LBLeastConnections
	r2, err := NewRouter([]config.Route{rt}, noRetryProxyConfig(), nil, nil, WithDiscovery(manager), WithPrevious(r1))
	require.NoError(t, err)
	r2.Activate()
	r1.Retire(r2)
	g2, _ := manager.Group("/")
	assert.Same(t, g1, g2)
	assert.Same(t, b1, r2.routes[0].pool.Backends()[0])
	assert.False(t, b1.Draining())

	// The new router follows the group from now on; the old one doesn't.
	f.set(a.srv.URL, b.srv.URL)
	require.Eventually(t, func() bool { return len(r2.routes[0].pool.Backends()) == 2 }, 3*time.Second, 10*time.Millisecond)
	assert.Len(t, r1.routes[0].pool.Backends(), 1)

	// Changed discovery settings: a new group replaces the old one.
	rt.Discovery = fileDiscovery(f)
	rt.Discovery.MaxInstances = 1
	r3, err := NewRouter([]config.Route{rt}, noRetryProxyConfig(), nil, nil, WithDiscovery(manager), WithPrevious(r2))
	require.NoError(t, err)
	r3.Activate()
	r2.Retire(r3)
	g3, _ := manager.Group("/")
	assert.NotSame(t, g2, g3)
	assert.Len(t, r3.routes[0].pool.Backends(), 1)
	r3.Close()
}

// BenchmarkRouter_Discovery compares the request path of a route with
// static backends and one whose backends come from service discovery:
// discovery runs in the background and swaps the pool's backend list,
// so a request does exactly the same work either way.
//
// Run with: go test ./internal/proxy -run '^$' -bench Router_Discovery -benchmem
func BenchmarkRouter_Discovery(b *testing.B) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	backends := []*httptest.Server{httptest.NewServer(handler), httptest.NewServer(handler)}
	defer backends[0].Close()
	defer backends[1].Close()

	dir := b.TempDir()
	path := filepath.Join(dir, "backends.yaml")
	var file strings.Builder
	file.WriteString("backends:\n")
	var static []config.BackendConfig
	for _, s := range backends {
		u, _ := url.Parse(s.URL)
		fmt.Fprintf(&file, "  - address: %s\n", u.Host)
		static = append(static, config.BackendConfig{Target: s.URL})
	}
	if err := os.WriteFile(path, []byte(file.String()), 0o600); err != nil {
		b.Fatal(err)
	}
	routes := map[string]config.Route{
		"static": {PathPrefix: "/", Backends: static},
		"discovered": {PathPrefix: "/", Discovery: &config.DiscoveryConfig{
			Type: config.DiscoveryFile, File: &config.FileDiscovery{Path: path, Debounce: config.Duration{Duration: 10 * time.Millisecond}},
			RefreshInterval: config.Duration{Duration: time.Minute}, MaxInstances: 100, AllowedCIDRs: []string{"127.0.0.0/8"},
		}},
	}
	for _, name := range []string{"static", "discovered"} {
		b.Run(name, func(b *testing.B) {
			router, err := NewRouter([]config.Route{routes[name]}, noRetryProxyConfig(), nil, nil)
			if err != nil {
				b.Fatal(err)
			}
			defer router.Close()
			if n := len(router.routes[0].pool.Backends()); n != 2 {
				b.Fatalf("%d backends", n)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
				if rec.Code != http.StatusOK {
					b.Fatalf("status %d", rec.Code)
				}
			}
		})
	}
}
