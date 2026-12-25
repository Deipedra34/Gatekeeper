package admin_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func quotaAdminYAML(target string) string {
	return fmt.Sprintf(`
rate_limit:
  tiers:
    default: {requests_per_second: 1000, burst: 1000}
routes:
  - path_prefix: /
    target: %s
quotas:
  enabled: true
  tiers: {default: {daily: 5, monthly: 100}}
  groups:
    - {name: reports, routes: [/], tiers: {default: {hourly: 50}}}
`, target)
}

// use sends n requests through the public listener; they're counted by
// the test client's address.
func (h *harness) use(n int) {
	h.t.Helper()
	for range n {
		resp, err := http.Get(h.public.URL + "/x")
		require.NoError(h.t, err)
		resp.Body.Close()
		require.Equal(h.t, http.StatusOK, resp.StatusCode)
	}
}

func period(t *testing.T, r response, name, group string) map[string]any {
	t.Helper()
	for _, p := range r.json["periods"].([]any) {
		m := p.(map[string]any)
		g, _ := m["group"].(string)
		if m["period"] == name && g == group {
			return m
		}
	}
	t.Fatalf("no %s period for group %q in %s", name, group, r.raw)
	return nil
}

func TestQuotaAdmin_UsageResetOverrideGrant(t *testing.T) {
	backend, _ := namedBackend(t, "b")
	h := start(t, quotaAdminYAML(backend.URL), harnessOptions{})
	h.use(3)

	r := h.call(http.MethodGet, "/admin/v1/quotas/127.0.0.1", adminToken, "")
	require.Equal(t, http.StatusOK, r.status, r.raw)
	assert.Equal(t, float64(3), period(t, r, "daily", "")["used"])
	assert.Equal(t, float64(2), period(t, r, "daily", "")["remaining"])
	assert.Equal(t, float64(3), period(t, r, "hourly", "reports")["used"])

	r = h.call(http.MethodPut, "/admin/v1/quotas/127.0.0.1/override", adminToken, `{"limits": {"daily": 10}}`)
	require.Equal(t, http.StatusOK, r.status, r.raw)
	assert.Equal(t, float64(10), period(t, response{json: r.json["quota"].(map[string]any)}, "daily", "")["limit"])

	r = h.call(http.MethodPost, "/admin/v1/quotas/127.0.0.1/grant", adminToken, `{"period": "daily", "amount": 5, "ttl": "1h"}`)
	require.Equal(t, http.StatusOK, r.status, r.raw)
	r = h.call(http.MethodGet, "/admin/v1/quotas/127.0.0.1", adminToken, "")
	assert.Equal(t, float64(15), period(t, r, "daily", "")["limit"], "override plus grant")
	assert.Len(t, r.json["grants"], 1)

	r = h.call(http.MethodPost, "/admin/v1/quotas/127.0.0.1/reset?dry_run=true", adminToken, "")
	require.Equal(t, http.StatusOK, r.status, r.raw)
	assert.Equal(t, true, r.json["dry_run"])
	r = h.call(http.MethodPost, "/admin/v1/quotas/127.0.0.1/reset", adminToken, `{"period": "daily"}`)
	require.Equal(t, http.StatusOK, r.status, r.raw)
	q := r.json["quota"].(map[string]any)
	assert.Equal(t, http.StatusOK, r.status)
	r = h.call(http.MethodGet, "/admin/v1/quotas/127.0.0.1", adminToken, "")
	assert.Equal(t, float64(0), period(t, r, "daily", "")["used"])
	assert.Equal(t, float64(3), period(t, r, "monthly", "")["used"], "only daily was reset")
	assert.NotNil(t, q)

	recs := h.auditRecords()
	var actions []string
	for _, rec := range recs {
		actions = append(actions, fmt.Sprint(rec["method"], " ", rec["path"]))
	}
	assert.Contains(t, actions, "PUT /admin/v1/quotas/127.0.0.1/override")
	assert.Contains(t, actions, "POST /admin/v1/quotas/127.0.0.1/grant")
}

func TestQuotaAdmin_RejectsBadInput(t *testing.T) {
	backend, _ := namedBackend(t, "b")
	h := start(t, quotaAdminYAML(backend.URL), harnessOptions{})
	assert.Equal(t, http.StatusUnauthorized, h.call(http.MethodGet, "/admin/v1/quotas/127.0.0.1", "", "").status)
	r := h.call(http.MethodGet, "/admin/v1/quotas/raw-secret-key", adminToken, "")
	assert.Equal(t, http.StatusBadRequest, r.status)
	for _, rec := range h.auditRecords() {
		assert.NotContains(t, fmt.Sprint(rec["path"]), "raw-secret-key", "a raw key never reaches the audit log")
	}
	assert.Equal(t, http.StatusBadRequest, h.call(http.MethodPost, "/admin/v1/quotas/127.0.0.1/grant", adminToken, `{"period": "daily", "amount": 1}`).status)
	assert.Equal(t, http.StatusBadRequest, h.call(http.MethodPut, "/admin/v1/quotas/127.0.0.1/override", adminToken, `{"group": "nope", "limits": {"daily": 1}}`).status)
	assert.Equal(t, http.StatusBadRequest, h.call(http.MethodGet, "/admin/v1/quotas/usage", adminToken, "").status)
}
