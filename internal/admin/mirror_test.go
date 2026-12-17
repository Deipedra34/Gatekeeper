package admin_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mirrorAdminYAML is a gateway with "/api" proxied to primary and
// mirrored, comparing responses, to shadow, whose URL carries
// credentials; "/plain" doesn't mirror.
func mirrorAdminYAML(primary, shadow string) string {
	return fmt.Sprintf(`
rate_limit:
  algorithm: token_bucket
  tiers:
    default: {requests_per_second: 1000, burst: 1000}
routes:
  - path_prefix: "/api"
    target: %q
    cache: {enabled: false}
    mirror:
      enabled: true
      backends: [{target: %q}]
      compare: {enabled: true, diff_buffer_size: 3}
  - path_prefix: "/plain"
    target: %q
`, primary, shadow, primary)
}

func TestAdmin_MirrorDiffs(t *testing.T) {
	primary, _ := namedBackend(t, "primary-body-text")
	shadow, shadowHits := namedBackend(t, "shadow-body-text")
	creds := "http://user:shadow-password@" + shadow.Listener.Addr().String()
	h := start(t, mirrorAdminYAML(primary.URL, creds), harnessOptions{})

	empty := h.call(http.MethodGet, "/admin/v1/mirror/api/diffs", adminToken, "")
	require.Equal(t, http.StatusOK, empty.status, empty.raw)
	assert.Equal(t, "/api", empty.json["route"])
	assert.Equal(t, []any{}, empty.json["diffs"])

	for i := range 5 {
		h.get(fmt.Sprintf("/api/items/%d?token=query-secret", i), http.Header{"Authorization": {"Bearer client-secret"}})
	}
	require.Eventually(t, func() bool {
		r := h.call(http.MethodGet, "/admin/v1/mirror/api/diffs", adminToken, "")
		c, _ := r.json["compare"].(map[string]any)
		return c["mismatches"] == 5.0
	}, 5*time.Second, 10*time.Millisecond)
	assert.EqualValues(t, 5, shadowHits.Load())

	all := h.call(http.MethodGet, "/admin/v1/mirror/%2Fapi/diffs", adminToken, "")
	require.Equal(t, http.StatusOK, all.status)
	c := all.json["compare"].(map[string]any)
	assert.Equal(t, true, c["enabled"])
	assert.Equal(t, 5.0, c["recorded"])
	assert.Equal(t, 3.0, c["buffer_size"])
	assert.Equal(t, false, all.json["auto_disabled"])
	diffs := all.json["diffs"].([]any)
	require.Len(t, diffs, 3, "the buffer keeps the newest 3")
	d := diffs[0].(map[string]any)
	assert.Equal(t, "/api/items/4", d["path"], "newest first, query dropped")
	assert.Equal(t, []any{"body"}, d["reasons"])
	for _, secret := range []string{"query-secret", "client-secret", "shadow-password", "primary-body-text", "shadow-body-text"} {
		assert.NotContains(t, all.raw, secret, "bodies, queries and credentials are never shown")
	}

	one := h.call(http.MethodGet, "/admin/v1/mirror/api/diffs?limit=1", adminToken, "")
	assert.Len(t, one.json["diffs"], 1)

	for _, bad := range []string{"0", "1001", "x"} {
		r := h.call(http.MethodGet, "/admin/v1/mirror/api/diffs?limit="+bad, adminToken, "")
		assert.Equal(t, http.StatusBadRequest, r.status, bad)
	}
	assert.Equal(t, http.StatusConflict, h.call(http.MethodGet, "/admin/v1/mirror/plain/diffs", adminToken, "").status)
	assert.Equal(t, http.StatusNotFound, h.call(http.MethodGet, "/admin/v1/mirror/nope/diffs", adminToken, "").status)
	assert.Equal(t, http.StatusUnauthorized, h.call(http.MethodGet, "/admin/v1/mirror/api/diffs", "", "").status)

	// Admin requests never reach the router, so they're never mirrored.
	assert.EqualValues(t, 5, shadowHits.Load())
}

func TestAdmin_ConfigRedactsShadowCredentials(t *testing.T) {
	primary, _ := namedBackend(t, "primary")
	shadow, _ := namedBackend(t, "shadow")
	creds := "http://user:shadow-password@" + shadow.Listener.Addr().String()
	h := start(t, mirrorAdminYAML(primary.URL, creds), harnessOptions{})

	r := h.call(http.MethodGet, "/admin/v1/config", adminToken, "")
	require.Equal(t, http.StatusOK, r.status)
	assert.NotContains(t, r.raw, "shadow-password")
	assert.Contains(t, r.raw, shadow.Listener.Addr().String())
}
