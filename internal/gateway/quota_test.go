package gateway_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/gateway"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/quota"
	"gatekeeper/internal/ratelimiter/store"
)

// quotaBackend answers with status (200 when 0) and counts hits.
func quotaBackend(t *testing.T, status *atomic.Int64) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if s := status.Load(); s != 0 {
			w.WriteHeader(int(s))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func quotaConfig(target, quotas string) string {
	return fmt.Sprintf(`
rate_limit:
  scope: header
  header_name: X-Client-ID
  tiers:
    default: {requests_per_second: 1000, burst: 1000}
    tiny: {requests_per_second: 0.001, burst: 2}
  clients: {tiny-client: tiny}
proxy:
  retry: {max_retries: 2, base_backoff: 1ms, max_backoff: 2ms}
routes:
  - path_prefix: /q
    target: %[1]s
    cache: {enabled: false}
    circuit_breaker: {enabled: false}
  - path_prefix: /cached
    target: %[1]s
    circuit_breaker: {enabled: false}
  - path_prefix: /plain
    target: %[1]s
quotas:
  enabled: true
  soft_limits: [50]
  routes: [/q, /cached]
%s`, target, quotas)
}

func get(g *gateway.Gateway, path, client string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("X-Client-ID", client)
	req.RemoteAddr = "192.0.2.10:1234"
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

func TestQuota_HeadersAnd429(t *testing.T) {
	var status atomic.Int64
	srv, hits := quotaBackend(t, &status)
	g := newGateway(t, writeConfig(t, t.TempDir(), "c.yaml", quotaConfig(srv.URL, `  tiers: {default: {daily: 2}}`)))

	rec := get(g, "/q", "a")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "2", rec.Header().Get("X-Quota-Limit"))
	assert.Equal(t, "1", rec.Header().Get("X-Quota-Remaining"))
	assert.Equal(t, "daily", rec.Header().Get("X-Quota-Period"))
	reset, err := strconv.ParseInt(rec.Header().Get("X-Quota-Reset"), 10, 64)
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now().UTC().Truncate(24*time.Hour).Add(24*time.Hour), time.Unix(reset, 0), time.Second)
	assert.Contains(t, rec.Header().Get("X-Quota-Warning"), "50% of the daily quota used")

	assert.Equal(t, "0", get(g, "/q", "a").Header().Get("X-Quota-Remaining"))
	rec = get(g, "/q", "a")
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.NotEmpty(t, rec.Header().Get("Retry-After"))
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, "quota_exceeded", body["error"])
	assert.Equal(t, "daily", body["period"])
	assert.NotContains(t, rec.Body.String(), "192.0.2.10", "no client identity in the body")
	assert.Equal(t, int64(2), hits.Load(), "the refused request never reached the backend")

	plain := get(g, "/plain", "a")
	assert.Equal(t, http.StatusOK, plain.Code)
	assert.Empty(t, plain.Header().Get("X-Quota-Limit"), "routes without quotas are untouched")
}

func newGatewayWithMetrics(t *testing.T, path string) (*gateway.Gateway, *metrics.Metrics) {
	t.Helper()
	cfg, err := config.Load(path)
	require.NoError(t, err)
	st := store.NewMemoryStore()
	t.Cleanup(func() { st.Close() })
	m := metrics.New()
	g, err := gateway.New(cfg, path, st, m, log.New(io.Discard, "", 0))
	require.NoError(t, err)
	return g, m
}

func scrape(t *testing.T, m *metrics.Metrics) string { return scrapeMetrics(t, m) }

// quotaClientFor is the test requests' quota client: unauthenticated,
// so counted by address.
func quotaClientFor(_ *gateway.Gateway, tier string) quota.Client {
	return quota.Client{ID: "192.0.2.10", Tier: tier}
}
