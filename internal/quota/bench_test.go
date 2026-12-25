package quota

import (
	"context"
	"io"
	"log"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"gatekeeper/internal/config"
	"gatekeeper/internal/ratelimiter/store"
)

func benchEngine(b *testing.B, st store.Store) *Engine {
	b.Helper()
	e, err := New(testConfig(config.QuotaConfig{
		Tiers: map[string]config.QuotaLimits{"free": {"monthly": 1 << 40, "daily": 1 << 40, "rolling_24h": 1 << 40}},
	}), st, WithLogger(log.New(io.Discard, "", 0)))
	if err != nil {
		b.Fatal(err)
	}
	return e
}

// BenchmarkCheckAndCommit is the quota's cost on the request path: one
// check and one commit, three periods (one of them rolling), against the
// in-memory store and against Redis (miniredis, so without a network).
func BenchmarkCheckAndCommit(b *testing.B) {
	mr := miniredis.RunT(b)
	for name, st := range map[string]store.Store{
		"memory": store.NewMemoryStore(),
		"redis":  store.NewRedisStore(mr.Addr(), "", 0, time.Second),
	} {
		b.Run(name, func(b *testing.B) {
			e := benchEngine(b, st)
			ctx := context.Background()
			req := Request{Route: "/api", Method: "GET"}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				c := Client{ID: "jwt:" + strconv.Itoa(i%1000), Tier: "free"}
				i++
				d, err := e.Check(ctx, req, c)
				if err != nil || !d.Allowed() {
					b.Fatal(err)
				}
				if err := e.Commit(ctx, d); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkUncovered is a request on a route without a quota: what every
// other route pays.
func BenchmarkUncovered(b *testing.B) {
	e := benchEngine(b, store.NewMemoryStore())
	b.ReportAllocs()
	for b.Loop() {
		if e.Covers("/other") {
			b.Fatal("covered")
		}
	}
}
