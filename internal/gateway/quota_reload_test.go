package gateway_test

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQuota_ReloadKeepsCountersAndAppliesNewLimits(t *testing.T) {
	var status atomic.Int64
	srv, _ := quotaBackend(t, &status)
	dir := t.TempDir()
	path := writeConfig(t, dir, "c.yaml", quotaConfig(srv.URL, `  tiers: {default: {daily: 2}}`))
	g := newGateway(t, path)
	get(g, "/q", "a")
	get(g, "/q", "a")
	require.Equal(t, http.StatusTooManyRequests, get(g, "/q", "a").Code)

	writeConfig(t, dir, "c.yaml", quotaConfig(srv.URL, `  tiers: {default: {daily: 3}}`))
	require.NoError(t, g.Reload())
	rec := get(g, "/q", "a")
	require.Equal(t, http.StatusOK, rec.Code, "the new limit applies at once")
	assert.Equal(t, "0", rec.Header().Get("X-Quota-Remaining"), "usage survived the reload")
}

func TestQuota_MetricsHaveNoClientLabels(t *testing.T) {
	var status atomic.Int64
	srv, _ := quotaBackend(t, &status)
	g, m := newGatewayWithMetrics(t, writeConfig(t, t.TempDir(), "c.yaml", quotaConfig(srv.URL, `  tiers: {default: {daily: 1}}`)))
	get(g, "/q", "a")
	get(g, "/q", "a")
	out := scrape(t, m)
	assert.Contains(t, out, `gatekeeper_quota_exceeded_total{period="daily",route="/q",tier="default"} 1`)
	assert.Contains(t, out, `gatekeeper_quota_consumed_units_total{route="/q",tier="default"} 1`)
	assert.Contains(t, out, `gatekeeper_quota_clients_above_threshold{group="-",period="daily",tier="default"} 1`)
	assert.Contains(t, out, `gatekeeper_quota_soft_limit_warnings_total{period="daily",route="/q",threshold="50",tier="default"} 1`)
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "gatekeeper_quota_") {
			assert.NotContains(t, line, "client=", line)
			assert.NotContains(t, line, "192.0.2.10", line)
		}
	}
}
