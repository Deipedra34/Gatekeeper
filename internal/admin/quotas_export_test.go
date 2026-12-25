package admin_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQuotaAdmin_UsageExportJSONAndCSV(t *testing.T) {
	backend, _ := namedBackend(t, "b")
	h := start(t, quotaAdminYAML(backend.URL), harnessOptions{})
	h.use(2)

	r := h.call(http.MethodGet, "/admin/v1/quotas/usage?period=daily&limit=1", adminToken, "")
	require.Equal(t, http.StatusOK, r.status, r.raw)
	assert.Equal(t, float64(1), r.json["total"])
	rows := r.json["usage"].([]any)
	require.Len(t, rows, 1)
	assert.Equal(t, "127.0.0.1", rows[0].(map[string]any)["client"])
	assert.Equal(t, "", r.json["next_cursor"])

	r = h.call(http.MethodGet, "/admin/v1/quotas/usage?period=hourly&format=csv", adminToken, "")
	require.Equal(t, http.StatusOK, r.status, r.raw)
	assert.Equal(t, "text/csv; charset=utf-8", r.header.Get("Content-Type"))
	lines := strings.Split(strings.TrimSpace(r.raw), "\n")
	require.Len(t, lines, 2)
	assert.Equal(t, "client,group,period,window_start,window_end,used", lines[0])
	assert.True(t, strings.HasPrefix(lines[1], "127.0.0.1,reports,hourly,"), lines[1])
	assert.True(t, strings.HasSuffix(lines[1], ",2"), lines[1])
}
