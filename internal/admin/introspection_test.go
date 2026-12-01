package admin_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAdminIntrospection_NotConfigured(t *testing.T) {
	backend, _ := namedBackend(t, "b")
	h := start(t, simpleYAML(backend.URL), harnessOptions{})
	r := h.call(http.MethodGet, "/admin/v1/introspection", adminToken, "")
	require.Equal(t, http.StatusOK, r.status, r.raw)
	assert.Equal(t, map[string]any{"configured": false}, r.json)
	assert.Equal(t, http.StatusUnauthorized, h.call(http.MethodGet, "/admin/v1/introspection", "", "").status)
}

func TestAdminIntrospection_HealthSettingsAndStats(t *testing.T) {
	const token = "opaque-admin-test-token"
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		resp := map[string]any{"active": false}
		if r.PostForm.Get("token") == token {
			resp = map[string]any{"active": true, "sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer idp.Close()
	t.Setenv("TEST_ADMIN_INTROSPECTION_SECRET", "admin-test-secret")
	backend, _ := namedBackend(t, "b")
	h := start(t, fmt.Sprintf(`
rate_limit:
  tiers:
    default: {requests_per_second: 1000, burst: 1000}
auth:
  enabled: true
  api_keys: [k]
  introspection:
    endpoint: %q
    allow_insecure_http: true
    client_id: gatekeeper
    client_secret_env: TEST_ADMIN_INTROSPECTION_SECRET
    required_scopes: []
    forward_claims: {sub: X-Auth-Subject}
routes:
  - path_prefix: "/"
    target: %q
    auth_mode: introspection
    cache: {enabled: false}
`, idp.URL, backend.URL), harnessOptions{})

	auth := http.Header{"Authorization": {"Bearer " + token}}
	for i := 0; i < 3; i++ {
		assert.Equal(t, http.StatusOK, h.get("/x", auth).StatusCode)
	}
	assert.Equal(t, http.StatusUnauthorized, h.get("/x", http.Header{"Authorization": {"Bearer nope"}}).StatusCode)

	r := h.call(http.MethodGet, "/admin/v1/introspection", adminToken, "")
	require.Equal(t, http.StatusOK, r.status, r.raw)
	assert.Equal(t, true, r.json["configured"])

	ep := r.json["endpoint"].(map[string]any)
	assert.Equal(t, idp.URL, ep["url"])
	assert.Equal(t, true, ep["insecure_http"])
	assert.Equal(t, "gatekeeper", ep["client_id"])
	assert.Equal(t, "closed", ep["circuit_breaker_state"])
	assert.Equal(t, true, ep["healthy"])

	settings := r.json["settings"].(map[string]any)
	assert.Equal(t, "fail_closed", settings["on_error"])
	assert.Equal(t, "30s", settings["cache_ttl"])
	assert.Equal(t, "sub", settings["identity_field"])
	assert.Equal(t, []any{"X-Auth-Subject"}, settings["forwarded_headers"])

	stats := r.json["stats"].(map[string]any)
	calls := stats["calls"].(map[string]any)
	assert.EqualValues(t, 1, calls["active"])
	assert.EqualValues(t, 1, calls["inactive"])
	cache := stats["cache"].(map[string]any)
	assert.EqualValues(t, 2, cache["hit"])
	assert.EqualValues(t, 2, cache["miss"])
	assert.Equal(t, 0.5, cache["hit_ratio"])
	assert.NotNil(t, stats["last_success_at"])
	assert.Nil(t, stats["last_error_at"])

	for _, secret := range []string{token, "admin-test-secret", "nope"} {
		assert.NotContains(t, r.raw, secret)
	}
	cfg := h.call(http.MethodGet, "/admin/v1/config", adminToken, "")
	assert.NotContains(t, cfg.raw, "admin-test-secret", "the config view names the variable, never its value")
	assert.Contains(t, cfg.raw, "TEST_ADMIN_INTROSPECTION_SECRET")
}
