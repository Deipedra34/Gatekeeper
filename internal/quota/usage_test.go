package quota

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/ratelimiter/store"
)

func TestUsage_CountingRules(t *testing.T) {
	off := false
	for _, tc := range []struct {
		name         string
		countFailed  bool
		cacheHits    *bool
		sent, cached bool
		status       int
		want         bool
	}{
		{"forwarded ok", false, nil, true, false, 200, true},
		{"forwarded 4xx", false, nil, true, false, 404, true},
		{"never sent", false, nil, false, false, 503, false},
		{"5xx free by default", false, nil, true, false, 502, false},
		{"5xx counted on request", true, nil, true, false, 502, true},
		{"no answer counted on request", true, nil, true, false, 0, true},
		{"cache hit counted by default", false, nil, false, true, 200, true},
		{"cache hit free on request", false, &off, false, true, 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEngine(t, config.QuotaConfig{
				Tiers:               map[string]config.QuotaLimits{"free": {"daily": 10}},
				CountFailedRequests: tc.countFailed, CountCacheHits: tc.cacheHits,
			}, store.NewMemoryStore(), &fakeClock{t: time.Now()})
			c := Client{ID: "jwt:u", Tier: "free"}
			d, err := e.Check(context.Background(), Request{Route: "/api"}, c)
			require.NoError(t, err)
			u := e.Track(d)
			ctx := WithUsage(context.Background(), u)
			if tc.sent {
				MarkSent(ctx)
				MarkSent(ctx) // a retry
			}
			if tc.cached {
				MarkCacheHit(ctx)
			}
			counted, err := u.Settle(ctx, tc.status)
			require.NoError(t, err)
			assert.Equal(t, tc.want, counted)
			again, _ := u.Settle(ctx, tc.status)
			assert.False(t, again, "settled once")
			got, err := e.Usage(context.Background(), c)
			require.NoError(t, err)
			want := int64(0)
			if tc.want {
				want = 1
			}
			assert.Equal(t, want, got.Periods[0].Used, "retries count once")
		})
	}
}
