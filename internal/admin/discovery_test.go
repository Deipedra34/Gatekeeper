package admin_test

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// backendsYAML lists servers' addresses as a file discovery source's
// file.
func backendsYAML(t *testing.T, urls ...string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("backends:\n")
	for _, raw := range urls {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		fmt.Fprintf(&b, "  - address: %s\n    tags: [blue]\n", u.Host)
	}
	return b.String()
}

func discoveryAdminYAML(file string) string {
	return fmt.Sprintf(`
rate_limit:
  algorithm: token_bucket
  tiers:
    default: {requests_per_second: 1000, burst: 1000}
routes:
  - path_prefix: "/api"
    cache: {enabled: false}
    discovery:
      type: file
      file: {path: %q, debounce: 10ms}
      refresh_interval: 1h
      allowed_cidrs: ["127.0.0.0/8"]
`, file)
}

func TestAdmin_DiscoveryListsGroups(t *testing.T) {
	a, _ := namedBackend(t, "a")
	b, _ := namedBackend(t, "b")
	file := filepath.Join(t.TempDir(), "backends.yaml")
	require.NoError(t, os.WriteFile(file, []byte(backendsYAML(t, a.URL, b.URL)), 0o600))
	h := start(t, discoveryAdminYAML(file), harnessOptions{})

	assert.Equal(t, http.StatusUnauthorized, h.call(http.MethodGet, "/admin/v1/discovery", "", "").status)

	r := h.call(http.MethodGet, "/admin/v1/discovery", adminToken, "")
	require.Equal(t, http.StatusOK, r.status, r.raw)
	groups := r.json["groups"].([]any)
	require.Len(t, groups, 1)
	g := groups[0].(map[string]any)
	assert.Equal(t, "/api", g["group"])
	assert.Equal(t, "file", g["source"])
	assert.Len(t, g["id"], 12)
	assert.Equal(t, 2.0, g["instance_count"])
	assert.Equal(t, false, g["serving_static"])
	assert.Equal(t, "", g["last_error"])
	assert.NotNil(t, g["last_refresh"])
	assert.NotNil(t, g["last_success"])
	inst := g["instances"].([]any)[0].(map[string]any)
	assert.Contains(t, []string{a.Listener.Addr().String(), b.Listener.Addr().String()}, inst["address"])
	assert.Equal(t, []any{"blue"}, inst["tags"])
}

func TestAdmin_DiscoveryRefresh(t *testing.T) {
	a, _ := namedBackend(t, "a")
	b, hitsB := namedBackend(t, "b")
	dir := t.TempDir()
	file := filepath.Join(dir, "backends.yaml")
	require.NoError(t, os.WriteFile(file, []byte(backendsYAML(t, a.URL)), 0o600))
	h := start(t, discoveryAdminYAML(file), harnessOptions{})

	// Change the file and refresh: the refresh reads it at once, and
	// returns with the result applied.
	require.NoError(t, os.WriteFile(file, []byte(backendsYAML(t, b.URL)), 0o600))
	r := h.call(http.MethodPost, "/admin/v1/discovery/api/refresh", adminToken, "")
	require.Equal(t, http.StatusOK, r.status, r.raw)
	assert.Equal(t, "discovery.refresh", r.json["action"])
	assert.Equal(t, true, r.json["completed"])
	g := r.json["group"].(map[string]any)
	assert.Equal(t, b.Listener.Addr().String(), g["instances"].([]any)[0].(map[string]any)["address"])

	// The pool already serves the refreshed set when the call returns.
	resp := h.get("/api/x", nil)
	resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.EqualValues(t, 1, hitsB.Load())

	id := g["id"].(string)
	assert.Equal(t, http.StatusOK, h.call(http.MethodPost, "/admin/v1/discovery/"+id+"/refresh", adminToken, "").status)
	assert.Equal(t, http.StatusOK, h.call(http.MethodPost, "/admin/v1/discovery/%2Fapi/refresh", adminToken, "").status)
	nf := h.call(http.MethodPost, "/admin/v1/discovery/nope/refresh", adminToken, "")
	assert.Equal(t, http.StatusNotFound, nf.status)
	assert.Equal(t, "not_found", nf.errorCode())
	assert.Equal(t, http.StatusUnauthorized, h.call(http.MethodPost, "/admin/v1/discovery/api/refresh", "", "").status)

	require.Eventually(t, func() bool {
		for _, rec := range h.auditRecords() {
			if rec["method"] == http.MethodPost && strings.HasPrefix(fmt.Sprint(rec["path"]), "/admin/v1/discovery/") {
				return true
			}
		}
		return false
	}, 2*time.Second, 10*time.Millisecond, "refreshes are audit-logged like every admin call")
}

func TestAdmin_DiscoveryWithoutGroups(t *testing.T) {
	a, _ := namedBackend(t, "a")
	h := start(t, simpleYAML(a.URL), harnessOptions{})
	r := h.call(http.MethodGet, "/admin/v1/discovery", adminToken, "")
	require.Equal(t, http.StatusOK, r.status)
	assert.Equal(t, []any{}, r.json["groups"])
}
