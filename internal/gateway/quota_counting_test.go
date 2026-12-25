package gateway_test

import (
	"fmt"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQuota_RateLimitedRequestsDontCount(t *testing.T) {
	var status atomic.Int64
	srv, _ := quotaBackend(t, &status)
	g := newGateway(t, writeConfig(t, t.TempDir(), "c.yaml", quotaConfig(srv.URL, `  tiers: {tiny: {daily: 5}}`)))
	assert.Equal(t, "4", get(g, "/q", "tiny-client").Header().Get("X-Quota-Remaining"))
	assert.Equal(t, "3", get(g, "/q", "tiny-client").Header().Get("X-Quota-Remaining"))
	for range 3 {
		assert.Equal(t, http.StatusTooManyRequests, get(g, "/q", "tiny-client").Code)
	}
	u, err := g.Quota().Usage(t.Context(), quotaClientFor(g, "tiny"))
	require.NoError(t, err)
	assert.Equal(t, int64(2), u.Periods[0].Used, "rate-limited requests used no quota")
}

func TestQuota_FailedRequestsAndRetries(t *testing.T) {
	for _, countFailed := range []bool{false, true} {
		t.Run(strconv.FormatBool(countFailed), func(t *testing.T) {
			var status atomic.Int64
			status.Store(http.StatusServiceUnavailable)
			srv, hits := quotaBackend(t, &status)
			g := newGateway(t, writeConfig(t, t.TempDir(), "c.yaml", quotaConfig(srv.URL,
				fmt.Sprintf("  count_failed_requests: %v\n  tiers: {default: {daily: 10}}", countFailed))))
			rec := get(g, "/q", "a")
			assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
			assert.Equal(t, int64(3), hits.Load(), "three attempts")
			u, err := g.Quota().Usage(t.Context(), quotaClientFor(g, "default"))
			require.NoError(t, err)
			want := int64(0)
			if countFailed {
				want = 1
			}
			assert.Equal(t, want, u.Periods[0].Used, "a retried request counts once, if at all")
		})
	}
}

func TestQuota_CacheHits(t *testing.T) {
	for _, count := range []bool{true, false} {
		t.Run(strconv.FormatBool(count), func(t *testing.T) {
			var status atomic.Int64
			srv, hits := quotaBackend(t, &status)
			g := newGateway(t, writeConfig(t, t.TempDir(), "c.yaml", quotaConfig(srv.URL,
				fmt.Sprintf("  count_cache_hits: %v\n  tiers: {default: {daily: 10}}", count))))
			get(g, "/cached/x", "a")
			hit := get(g, "/cached/x", "a")
			require.Equal(t, "HIT", hit.Header().Get("X-Cache"))
			assert.Equal(t, int64(1), hits.Load())
			want, remaining := int64(1), "9"
			if count {
				want, remaining = 2, "8"
			}
			assert.Equal(t, remaining, hit.Header().Get("X-Quota-Remaining"))
			u, err := g.Quota().Usage(t.Context(), quotaClientFor(g, "default"))
			require.NoError(t, err)
			assert.Equal(t, want, u.Periods[0].Used)
		})
	}
}
