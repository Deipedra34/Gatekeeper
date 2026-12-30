package gateway_test

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"gatekeeper/internal/apikeys"
	"gatekeeper/internal/config"
	"gatekeeper/internal/gateway"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/ratelimiter/store"
	"gatekeeper/internal/tracing"
	"gatekeeper/internal/websocket/wstest"
)

const configKey = "plain-config-key"

func managedYAML(target, routeExtra, managedExtra, more string) string {
	return fmt.Sprintf(`
auth:
  enabled: true
  api_keys: [%q]
  jwt: {algorithm: HS256, secret: "0123456789abcdef0123456789abcdef"}
rate_limit:
  scope: api_key
  tiers:
    default: {requests_per_second: 1000, burst: 1000}
    tiny: {requests_per_second: 0.001, burst: 2}
routes:
  - path_prefix: /a
    target: %[2]q
%[3]s
  - path_prefix: /b
    target: %[2]q
    auth_mode: either
api_keys:
  managed:
    enabled: true
    pepper_env: GATEWAY_TEST_PEPPER
    expiry_warning: 24h
%[4]s
%[5]s
`, configKey, target, routeExtra, managedExtra, more)
}

// managedGateway is a gateway with managed keys, its log, and its metrics.
type managedGateway struct {
	*gateway.Gateway
	path string
	m    *metrics.Metrics
	logs syncBuffer
}

func newManagedGateway(t *testing.T, yaml string, opts ...gateway.Option) *managedGateway {
	t.Helper()
	t.Setenv("GATEWAY_TEST_PEPPER", strings.Repeat("test-pepper-", 4))
	g := &managedGateway{path: writeConfig(t, t.TempDir(), "c.yaml", yaml), m: metrics.New()}
	cfg, err := config.Load(g.path)
	require.NoError(t, err)
	st := store.NewMemoryStore()
	t.Cleanup(func() { st.Close() })
	g.Gateway, err = gateway.New(cfg, g.path, st, g.m, log.New(&g.logs, "", 0), opts...)
	require.NoError(t, err)
	t.Cleanup(g.Close)
	return g
}

func (g *managedGateway) create(t *testing.T, edit func(*apikeys.Spec)) (id, key string) {
	t.Helper()
	spec := apikeys.Spec{Name: "test", Owner: "acme"}
	if edit != nil {
		edit(&spec)
	}
	k, full, err := g.Keys().Create(t.Context(), spec, "test")
	require.NoError(t, err)
	return k.ID, full
}

func (g *managedGateway) do(method, path, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	if key != "" {
		req.Header.Set("X-API-Key", key)
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

func okBackend(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	t.Cleanup(srv.Close)
	return srv
}

func TestManagedKeys_Enforcement(t *testing.T) {
	g := newManagedGateway(t, managedYAML(okBackend(t).URL, "", "", ""))
	id, key := g.create(t, nil)
	unknown, _, _, err := apikeys.Generate("gk_live")
	require.NoError(t, err)
	for _, path := range []string{"/a", "/b"} {
		assert.Equal(t, 200, g.do("GET", path, key).Code)
		assert.Equal(t, 200, g.do("GET", path, configKey).Code, "config keys keep working")
	}
	missing := g.do("GET", "/a", "")
	assert.Equal(t, 401, missing.Code)

	_, scoped := g.create(t, func(s *apikeys.Spec) { s.Scopes.Routes = []string{"/b"}; s.Scopes.Methods = []string{"GET"} })
	_, elsewhere := g.create(t, func(s *apikeys.Spec) { s.AllowedCIDRs = []string{"10.0.0.0/8"} })
	assert.Equal(t, 200, g.do("GET", "/b", scoped).Code)
	wrongRoute, wrongMethod, wrongAddr := g.do("GET", "/a", scoped), g.do("POST", "/b", scoped), g.do("GET", "/b", elsewhere)
	for _, rec := range []*httptest.ResponseRecorder{wrongRoute, wrongMethod, wrongAddr} {
		assert.Equal(t, 403, rec.Code)
		assert.Equal(t, wrongRoute.Body.String(), rec.Body.String(), "doesn't say what's wrong")
	}

	_, err = g.Keys().Revoke(t.Context(), id)
	require.NoError(t, err)
	for _, bad := range []string{key, unknown, "nonsense"} {
		rec := g.do("GET", "/a", bad)
		assert.Equal(t, 401, rec.Code)
		assert.Equal(t, missing.Body.String(), rec.Body.String())
		assert.Equal(t, missing.Header(), rec.Header())
		assert.Equal(t, 401, g.do("GET", "/b", bad).Code)
	}
	assert.Equal(t, 2.0, testutil.ToFloat64(g.m.ManagedKeyAuthFailures.WithLabelValues("revoked")))
	assert.Equal(t, 4.0, testutil.ToFloat64(g.m.ManagedKeyAuthFailures.WithLabelValues("unknown")))
	assert.Equal(t, 2.0, testutil.ToFloat64(g.m.ManagedKeyAuthFailures.WithLabelValues("scope")))
	assert.Equal(t, 1.0, testutil.ToFloat64(g.m.ManagedKeyAuthFailures.WithLabelValues("cidr")))
	assert.Equal(t, 3.0, testutil.ToFloat64(g.m.ManagedKeyAuthSuccesses))
}

func TestManagedKeys_XForwardedForDoesntPassCIDRs(t *testing.T) {
	g := newManagedGateway(t, managedYAML(okBackend(t).URL, "", "", ""))
	_, key := g.create(t, func(s *apikeys.Spec) { s.AllowedCIDRs = []string{"10.0.0.0/8"} })
	req := httptest.NewRequest("GET", "/a", nil)
	req.Header.Set("X-API-Key", key)
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	assert.Equal(t, 403, rec.Code)
}

func TestManagedKeys_FailedLookupsGet429(t *testing.T) {
	g := newManagedGateway(t, managedYAML(okBackend(t).URL, "", "    max_failed_lookups: 2", ""))
	for range 2 {
		assert.Equal(t, 401, g.do("GET", "/a", "wrong").Code)
	}
	rec := g.do("GET", "/a", "wrong")
	assert.Equal(t, 429, rec.Code)
	assert.NotEmpty(t, rec.Header().Get("Retry-After"))
	assert.Equal(t, 200, g.do("GET", "/a", configKey).Code, "config keys aren't affected")
}

func TestManagedKeys_ExpiryWarning(t *testing.T) {
	g := newManagedGateway(t, managedYAML(okBackend(t).URL, "", "", ""))
	soon, later := time.Now().Add(time.Hour), time.Now().Add(48*time.Hour)
	_, expiring := g.create(t, func(s *apikeys.Spec) { s.ExpiresAt = &soon })
	_, fine := g.create(t, func(s *apikeys.Spec) { s.ExpiresAt = &later })
	assert.Equal(t, soon.UTC().Format(time.RFC3339), g.do("GET", "/a", expiring).Header().Get("X-Key-Expires-Soon"))
	assert.Empty(t, g.do("GET", "/a", fine).Header().Get("X-Key-Expires-Soon"), "not even from the cached response")
}

func TestManagedKeys_TierAndOwnerFeedLimitsAndQuotas(t *testing.T) {
	g := newManagedGateway(t, managedYAML(okBackend(t).URL, "", "", "quotas: {enabled: true, tiers: {default: {daily: 2}}}"))
	tiny := func(s *apikeys.Spec) { s.Tier = "tiny"; s.Owner = "small" }
	id, first := g.create(t, tiny)
	_, second := g.create(t, tiny)
	assert.Equal(t, 200, g.do("GET", "/a", first).Code)
	_, rotated, err := g.Keys().Rotate(t.Context(), id, nil)
	require.NoError(t, err)
	assert.Equal(t, 200, g.do("GET", "/a", rotated).Code)
	assert.Equal(t, 429, g.do("GET", "/a", second).Code, "an owner's keys share a bucket, and rotating refills nothing")
	assert.Equal(t, 1.0, testutil.ToFloat64(g.m.RequestsRejected.WithLabelValues("owner:small", "tiny")))

	_, a := g.create(t, nil)
	_, b := g.create(t, nil)
	assert.Equal(t, "1", g.do("GET", "/a", a).Header().Get("X-Quota-Remaining"))
	assert.Equal(t, "0", g.do("GET", "/a", b).Header().Get("X-Quota-Remaining"))
	assert.Equal(t, 429, g.do("GET", "/a", a).Code, "the owner's quota ran out")
}

func TestManagedKeys_RotatingKeepsTheSplitVariant(t *testing.T) {
	named := func(name string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(name)) }))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	yaml := managedYAML(okBackend(t).URL, "", "", "")
	yaml = strings.Replace(yaml, "  - path_prefix: /b", fmt.Sprintf(`  - path_prefix: /split
    cache: {enabled: false}
    traffic_split:
      enabled: true
      sticky: {by: api_key}
      variants:
        - {name: stable, weight: 50, target: %q}
        - {name: canary, weight: 50, target: %q}
  - path_prefix: /b`, named("stable"), named("canary")), 1)
	g := newManagedGateway(t, yaml)
	seen := map[string]bool{}
	for i := range 20 {
		id, key := g.create(t, func(s *apikeys.Spec) { s.Owner = fmt.Sprintf("owner-%d", i) })
		before := g.do("GET", "/split", key).Body.String()
		_, rotated, err := g.Keys().Rotate(t.Context(), id, nil)
		require.NoError(t, err)
		assert.Equal(t, before, g.do("GET", "/split", rotated).Body.String())
		seen[before] = true
	}
	assert.Len(t, seen, 2, "owners are spread over both")
}

func TestManagedKeys_NeverMirrored(t *testing.T) {
	shadow := newMirrorShadow(t, false)
	g := newManagedGateway(t, managedYAML(okBackend(t).URL, fmt.Sprintf(`    cache: {enabled: false}
    mirror: {enabled: true, backends: [{target: %q}], forward_credentials: true}`, shadow.srv.URL), "", ""))
	_, key := g.create(t, nil)
	require.Equal(t, 200, g.do("GET", "/a", key).Code)
	shadow.waitGot(t, 1)
	require.Equal(t, 200, g.do("GET", "/a", configKey).Code)
	shadow.waitGot(t, 2)
	shadow.mu.Lock()
	defer shadow.mu.Unlock()
	assert.ElementsMatch(t, []string{"", configKey}, shadow.apiKeys, "forward_credentials covers config keys only")
}

func TestManagedKeys_SecretsStayOutOfLogsSpansAndMetrics(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	g := newManagedGateway(t, managedYAML(okBackend(t).URL, "", "", tracingOn),
		gateway.WithTracingOptions(tracing.WithSpanProcessor(rec), tracing.WithStdoutWriter(io.Discard)))
	id, key := g.create(t, nil)
	_, _, secret, err := apikeys.Parse(key)
	require.NoError(t, err)
	require.Equal(t, 200, g.do("GET", "/a", key).Code)
	_, err = g.Keys().Disable(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, 401, g.do("GET", "/a", key).Code)

	ids := 0
	for _, s := range rec.Ended() {
		for _, a := range s.Attributes() {
			assert.NotContains(t, a.Value.Emit(), secret)
			if a.Key == "auth.key_id" {
				assert.Equal(t, id, a.Value.AsString())
				ids++
			}
		}
	}
	assert.Equal(t, 2, ids)
	assert.NotContains(t, g.logs.String(), secret)
	scrape := httptest.NewRecorder()
	g.m.Handler().ServeHTTP(scrape, httptest.NewRequest("GET", "/metrics", nil))
	body, _ := io.ReadAll(scrape.Body)
	assert.NotContains(t, string(body), secret)
	assert.NotContains(t, string(body), id, "no per-key labels")
	assert.Contains(t, string(body), "gatekeeper_managed_key_auth_successes_total 1")
}

func TestManagedKeys_Reload(t *testing.T) {
	yaml := managedYAML(okBackend(t).URL, "", "", "")
	g := newManagedGateway(t, yaml)
	_, key := g.create(t, nil)
	live := g.Keys()
	require.NoError(t, g.Reload())
	assert.Same(t, live, g.Keys(), "unchanged settings keep the service and its cache")
	assert.Equal(t, 200, g.do("GET", "/a", key).Code)

	rewrite := func(s string) {
		require.NoError(t, os.WriteFile(g.path, []byte(s), 0o600))
	}
	rewrite(managedYAML(okBackend(t).URL, "", "    cache_ttl: 5s", ""))
	require.NoError(t, g.Reload())
	assert.NotSame(t, live, g.Keys())
	assert.Equal(t, 200, g.do("GET", "/a", key).Code, "the keys themselves stay")

	rewrite(managedYAML(okBackend(t).URL, "", "    cache_ttl: -5s", ""))
	require.Error(t, g.Reload())
	assert.Equal(t, 200, g.do("GET", "/a", key).Code)

	rewrite(strings.Replace(yaml, "    enabled: true\n    pepper_env", "    enabled: false\n    pepper_env", 1))
	require.NoError(t, g.Reload())
	assert.Nil(t, g.Keys())
	assert.Equal(t, 401, g.do("GET", "/a", key).Code)
	assert.Equal(t, 200, g.do("GET", "/a", configKey).Code)
}

func TestManagedKeys_WebSocketHandshake(t *testing.T) {
	backend := httptest.NewServer(wstest.EchoHandler())
	defer backend.Close()
	g := newManagedGateway(t, managedYAML(backend.URL, "    websocket: true", "", ""))
	srv := httptest.NewServer(g)
	defer srv.Close()
	id, key := g.create(t, nil)
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/a"
	c, _, err := wstest.Dial(url, http.Header{"X-Api-Key": {key}})
	require.NoError(t, err)
	defer c.Close()
	_, err = g.Keys().Revoke(t.Context(), id)
	require.NoError(t, err)
	_, resp, err := wstest.Dial(url, http.Header{"X-Api-Key": {key}})
	require.Error(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, 401, resp.StatusCode)
}

func TestManagedKeys_GRPCMetadata(t *testing.T) {
	t.Setenv("GATEWAY_TEST_PEPPER", strings.Repeat("test-pepper-", 4))
	be := newEchoBackend(t)
	h := newGRPCHarness(t, grpcGatewayYAML(be.target, okBackend(t).URL, 100, "",
		"api_keys: {managed: {enabled: true, pepper_env: GATEWAY_TEST_PEPPER}}"))
	k, key, err := h.gw.Keys().Create(t.Context(), apikeys.Spec{Name: "n", Owner: "acme"}, "")
	require.NoError(t, err)
	_, err = h.say(grpcCtx(t, "x-api-key", key), "hi")
	require.NoError(t, err)
	_, other, err := h.gw.Keys().Create(t.Context(), apikeys.Spec{Name: "n", Owner: "acme", Scopes: apikeys.Scopes{Routes: []string{"/api"}}}, "")
	require.NoError(t, err)
	_, err = h.say(grpcCtx(t, "x-api-key", other), "hi")
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = h.gw.Keys().Revoke(t.Context(), k.ID)
	require.NoError(t, err)
	_, err = h.say(grpcCtx(t, "x-api-key", key), "hi")
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}
