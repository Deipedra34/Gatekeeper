package gateway_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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

	"gatekeeper/internal/websocket/wstest"
)

const (
	aliceToken = "opaque-alice-4f9a2c"
	gwSecret   = "TEST_GW_INTROSPECTION_SECRET"
)

// tokenServer is a fake introspection endpoint.
type tokenServer struct {
	srv   *httptest.Server
	calls atomic.Int32
	mu    sync.Mutex
	known map[string]map[string]any
}

func newTokenServer(t *testing.T) *tokenServer {
	t.Helper()
	s := &tokenServer{known: map[string]map[string]any{
		aliceToken: {"active": true, "sub": "alice", "scope": "orders:read", "exp": time.Now().Add(time.Hour).Unix()},
	}}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		_ = r.ParseForm()
		s.mu.Lock()
		resp, ok := s.known[r.PostForm.Get("token")]
		s.mu.Unlock()
		if !ok {
			resp = map[string]any{"active": false}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

// introspectionGatewayYAML is a gateway with an introspection endpoint
// (settings in extra, indented under auth.introspection) and routes,
// which follow.
func introspectionGatewayYAML(endpoint, extra, routes string) string {
	return fmt.Sprintf(`
rate_limit:
  tiers:
    default: {requests_per_second: 1000, burst: 1000}
auth:
  enabled: true
  api_keys: [tester]
  introspection:
    endpoint: %q
    allow_insecure_http: true
    client_id: gatekeeper
    client_secret_env: %s
    forward_claims: {sub: X-Auth-Subject}
%s
routes:
%s`, endpoint, gwSecret, extra, routes)
}

func introspectedRoute(target string) string {
	return fmt.Sprintf(`  - path_prefix: "/"
    target: %q
    auth_mode: introspection
    cache: {enabled: false}
`, target)
}

// headerBackend records the X-Auth-Subject header of each request.
type headerBackend struct {
	srv  *httptest.Server
	mu   sync.Mutex
	subs []string
}

func newHeaderBackend(t *testing.T) *headerBackend {
	t.Helper()
	b := &headerBackend{}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.subs = append(b.subs, r.Header.Get("X-Auth-Subject"))
		b.mu.Unlock()
	}))
	t.Cleanup(b.srv.Close)
	return b
}

func (b *headerBackend) seen() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.subs...)
}

func TestGatewayIntrospection_EndToEnd(t *testing.T) {
	t.Setenv(gwSecret, "s3cret")
	idp := newTokenServer(t)
	b := newHeaderBackend(t)
	h := newSplitHarness(t, introspectionGatewayYAML(idp.srv.URL, "", introspectedRoute(b.srv.URL)))

	assert.Equal(t, http.StatusUnauthorized, h.get("/orders", "10.0.0.1:1").Code)
	assert.Equal(t, http.StatusUnauthorized, h.get("/orders", "10.0.0.1:1", "Authorization", "Bearer made-up").Code)
	for i := 0; i < 3; i++ {
		rec := h.get("/orders", "10.0.0.1:1", "Authorization", "Bearer "+aliceToken, "X-Auth-Subject", "root")
		assert.Equal(t, http.StatusOK, rec.Code)
	}
	assert.Equal(t, []string{"alice", "alice", "alice"}, b.seen(), "the backend gets the claim, never the client's copy")
	assert.EqualValues(t, 2, idp.calls.Load(), "one call per token: the rest came from the cache")

	m := h.m
	assert.Equal(t, 1.0, testutil.ToFloat64(m.IntrospectionCalls.WithLabelValues("active")))
	assert.Equal(t, 1.0, testutil.ToFloat64(m.IntrospectionCalls.WithLabelValues("inactive")))
	assert.Equal(t, 2.0, testutil.ToFloat64(m.IntrospectionCache.WithLabelValues("hit")))
	assert.Equal(t, 2.0, testutil.ToFloat64(m.IntrospectionCache.WithLabelValues("miss")))
	assert.Equal(t, 1, testutil.CollectAndCount(m.IntrospectionBreakerCollector()), "the breaker state is reported")
	assert.Contains(t, h.logs.String(), "GET /orders 401")
	assert.Contains(t, h.logs.String(), "auth=inactive", "the request log line says why")
	assert.Contains(t, h.logs.String(), "WARNING: the endpoint is plain http")
	assert.NotContains(t, h.logs.String(), aliceToken)
	assert.NotContains(t, h.logs.String(), "made-up")
}

func TestGatewayIntrospection_WarnsWhenAuthIsOff(t *testing.T) {
	b := newHeaderBackend(t)
	h := newSplitHarness(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1000, burst: 1000}
auth:
  enabled: false
routes:
`+introspectedRoute(b.srv.URL))
	assert.Contains(t, h.logs.String(), "routes with auth_mode introspection are NOT protected")
	assert.Equal(t, http.StatusOK, h.get("/x", "10.0.0.1:1").Code, "auth off is auth off, as for every mode")
}

func TestGatewayIntrospection_BlockedAddressesNeverCauseACall(t *testing.T) {
	t.Setenv(gwSecret, "s3cret")
	idp := newTokenServer(t)
	b := newHeaderBackend(t)
	h := newSplitHarness(t, introspectionGatewayYAML(idp.srv.URL, "", introspectedRoute(b.srv.URL))+`
access_control:
  mode: denylist
  deny: ["198.51.100.0/24"]
`)
	for i := 0; i < 5; i++ {
		assert.Equal(t, http.StatusForbidden, h.get("/orders", fmt.Sprintf("198.51.100.%d:1", i), "Authorization", "Bearer "+aliceToken).Code)
	}
	assert.Zero(t, idp.calls.Load(), "access control answers before auth")
}

func TestGatewayIntrospection_OtherRoutesUnchanged(t *testing.T) {
	t.Setenv(gwSecret, "s3cret")
	idp := newTokenServer(t)
	b := newHeaderBackend(t)
	h := newSplitHarness(t, introspectionGatewayYAML(idp.srv.URL, "", fmt.Sprintf(`  - path_prefix: "/keys"
    target: %q
    cache: {enabled: false}
`, b.srv.URL)+introspectedRoute(b.srv.URL)))

	assert.Equal(t, http.StatusOK, h.get("/keys/x", "10.0.0.1:1", testerKey, "tester").Code)
	assert.Equal(t, http.StatusUnauthorized, h.get("/keys/x", "10.0.0.1:1").Code)
	assert.Equal(t, http.StatusUnauthorized, h.get("/keys/x", "10.0.0.1:1", "Authorization", "Bearer "+aliceToken).Code,
		"an api_key route doesn't take bearer tokens")
	assert.Zero(t, idp.calls.Load(), "api_key routes never introspect")
}

func TestGatewayIntrospection_Reload(t *testing.T) {
	t.Setenv(gwSecret, "s3cret")
	idp := newTokenServer(t)
	b := newHeaderBackend(t)
	routes := introspectedRoute(b.srv.URL)
	h := newSplitHarness(t, introspectionGatewayYAML(idp.srv.URL, "", routes))
	first := h.gw.Introspector()
	require.NotNil(t, first)
	assert.Equal(t, http.StatusOK, h.get("/", "10.0.0.1:1", "Authorization", "Bearer "+aliceToken).Code)

	require.NoError(t, h.gw.Reload())
	assert.Same(t, first, h.gw.Introspector(), "unchanged settings: the same introspector, cache and breaker included")

	h.rewrite(t, introspectionGatewayYAML(idp.srv.URL, "    cache_ttl: 10s", routes))
	require.NoError(t, h.gw.Reload())
	second := h.gw.Introspector()
	assert.NotSame(t, first, second, "changed settings: a new one")
	assert.Equal(t, "10s", second.Config().CacheTTL.String())

	t.Setenv(gwSecret, "rotated")
	require.NoError(t, h.gw.Reload())
	assert.NotSame(t, second, h.gw.Introspector(), "a rotated secret is picked up by a reload")

	os.Unsetenv(gwSecret)
	err := h.gw.Reload()
	require.Error(t, err)
	assert.Contains(t, err.Error(), gwSecret)
	assert.NotContains(t, err.Error(), "rotated", "never the secret itself")
	t.Setenv(gwSecret, "rotated")
	assert.Equal(t, http.StatusOK, h.get("/", "10.0.0.1:1", "Authorization", "Bearer "+aliceToken).Code, "the old setup stays in force")

	h.rewrite(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1000, burst: 1000}
routes:
  - path_prefix: "/"
    target: "`+b.srv.URL+`"
`)
	require.NoError(t, h.gw.Reload())
	assert.Nil(t, h.gw.Introspector(), "removed with its section")
}

func TestGatewayIntrospection_WebSocketHandshake(t *testing.T) {
	t.Setenv(gwSecret, "s3cret")
	idp := newTokenServer(t)
	echo := httptest.NewServer(wstest.EchoHandler())
	t.Cleanup(echo.Close)
	h := newSplitHarness(t, introspectionGatewayYAML(idp.srv.URL, "", fmt.Sprintf(`  - path_prefix: "/ws"
    target: %q
    auth_mode: introspection
`, echo.URL)))
	gw := httptest.NewServer(h.gw)
	t.Cleanup(gw.Close)
	url := "ws" + strings.TrimPrefix(gw.URL, "http") + "/ws/echo"

	_, resp, err := wstest.Dial(url, nil)
	require.Error(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "the handshake needs a token")

	c, _, err := wstest.Dial(url, http.Header{"Authorization": {"Bearer " + aliceToken}})
	require.NoError(t, err, "introspected at the handshake")
	defer c.Close()
	require.NoError(t, c.WriteText("hi"))
	msg, err := c.ReadText()
	require.NoError(t, err)
	assert.Equal(t, "hi", msg)
	assert.EqualValues(t, 1, idp.calls.Load(), "once, at the handshake: frames aren't introspected")
}

func TestGatewayIntrospection_ValidationSeesForwardedClaims(t *testing.T) {
	t.Setenv(gwSecret, "s3cret")
	idp := newTokenServer(t)
	b := newHeaderBackend(t)
	spec := filepath.Join(t.TempDir(), "api.yaml")
	require.NoError(t, os.WriteFile(spec, []byte(`openapi: 3.0.3
info: {title: T, version: "1"}
paths:
  /orders:
    get:
      parameters:
        - {name: X-Auth-Subject, in: header, required: true, schema: {type: string, pattern: "^[a-z]+$"}}
      responses: {"200": {description: ok}}
`), 0o644))
	h := newSplitHarness(t, introspectionGatewayYAML(idp.srv.URL, "", introspectedRoute(b.srv.URL)+fmt.Sprintf(`    validation: {enabled: true, openapi_file: %q}
`, filepath.ToSlash(spec))))
	rec := h.get("/orders", "10.0.0.1:1", "Authorization", "Bearer "+aliceToken, "X-Auth-Subject", "NOT VALID")
	assert.Equal(t, http.StatusOK, rec.Code, "validation checks the claim the gateway forwards, not the client's copy: %s", rec.Body.String())
}

func TestGatewayIntrospection_Spans(t *testing.T) {
	t.Setenv(gwSecret, "s3cret")
	idp := newTokenServer(t)
	b := newHeaderBackend(t)
	tr := newTraced(t, tracingOn+introspectionGatewayYAML(idp.srv.URL, "", introspectedRoute(b.srv.URL)))

	header := http.Header{"Authorization": {"Bearer " + aliceToken}}
	require.Equal(t, http.StatusOK, tr.get("/orders", header).Code)
	require.Equal(t, http.StatusOK, tr.get("/orders", header).Code)
	require.Equal(t, http.StatusUnauthorized, tr.get("/orders", http.Header{"Authorization": {"Bearer bad-token-123"}}).Code)

	spans := spansByName(tr.rec)
	require.Len(t, spans["auth"], 3)
	for i, want := range []map[string]any{
		{"gatekeeper.auth.method": "introspection", "gatekeeper.auth.result": "success", "gatekeeper.introspection.cache": "miss"},
		{"gatekeeper.auth.method": "introspection", "gatekeeper.auth.result": "success", "gatekeeper.introspection.cache": "hit"},
		{"gatekeeper.auth.method": "introspection", "gatekeeper.auth.result": "failure", "gatekeeper.auth.reason": "inactive"},
	} {
		for key, value := range want {
			got, _ := attr(spans["auth"][i], key)
			assert.Equal(t, value, got, "auth span %d: %s", i, key)
		}
	}
	require.Len(t, spans["auth.introspection"], 2, "a call span only when the endpoint was asked")
	got, _ := attr(spans["auth.introspection"][0], "gatekeeper.introspection.result")
	assert.Equal(t, "active", got)

	for _, s := range tr.rec.Ended() {
		for _, kv := range s.Attributes() {
			v := kv.Value.Emit()
			assert.NotContains(t, v, aliceToken, "%s: %s", s.Name(), kv.Key)
			assert.NotContains(t, v, "bad-token-123", "%s: %s", s.Name(), kv.Key)
		}
	}
}
