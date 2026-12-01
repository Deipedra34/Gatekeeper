package introspection

import (
	"context"
	"testing"
	"time"

	"gatekeeper/internal/config"
	"gatekeeper/internal/ratelimiter/store"
)

// Run with: go test ./internal/introspection -run '^$' -bench . -benchmem

// benchIntrospector is an introspector over a memory store with token
// already cached (as active, or as inactive with negative caching).
func benchIntrospector(b *testing.B, active bool) *Introspector {
	b.Helper()
	f := newFakeIdP(b)
	if active {
		f.issue(secretToken, "alice", "orders:read", time.Hour, map[string]any{"plan": "premium"})
	}
	b.Setenv(secretEnv, testSecret)
	cfg := config.IntrospectionConfig{
		Endpoint: f.srv.URL, AllowInsecureHTTP: true, ClientID: testClientID, ClientSecretEnv: secretEnv,
		NegativeCacheTTL: config.Duration{Duration: time.Minute},
	}.WithDefaults()
	st := store.NewMemoryStore()
	b.Cleanup(func() { _ = st.Close() })
	in, err := New(cfg, st)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(in.Close)
	if _, err := in.Introspect(context.Background(), secretToken, "10.0.0.1"); err != nil {
		b.Fatal(err)
	}
	return in
}

func BenchmarkIntrospect_CacheHit(b *testing.B) {
	in := benchIntrospector(b, true)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := in.Introspect(ctx, secretToken, "10.0.0.1")
		if err != nil || out.Source != SourceCache {
			b.Fatalf("%v %v", out.Source, err)
		}
	}
}

func BenchmarkIntrospect_NegativeCacheHit(b *testing.B) {
	in := benchIntrospector(b, false)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := in.Introspect(ctx, secretToken, "10.0.0.1")
		if err != nil || out.Source != SourceNegativeCache {
			b.Fatalf("%v %v", out.Source, err)
		}
	}
}

func BenchmarkIntrospect_CacheHitParallel(b *testing.B) {
	in := benchIntrospector(b, true)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		ctx := context.Background()
		for pb.Next() {
			if _, err := in.Introspect(ctx, secretToken, "10.0.0.1"); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

func BenchmarkPolicyAndIdentity(b *testing.B) {
	r, err := Parse([]byte(`{"active":true,"sub":"alice","scope":"orders:read orders:write","aud":"gatekeeper","exp":4102444800,"plan":"premium"}`))
	if err != nil {
		b.Fatal(err)
	}
	p := Policy{Audience: "gatekeeper", Scopes: []string{"orders:read"}}
	cfg := config.IntrospectionConfig{IdentityField: config.IntrospectionIdentitySub, TierClaim: "plan"}
	now := time.Now()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if p.Check(r, now) != "" {
			b.Fatal("refused")
		}
		if _, ok := identify(cfg, r); !ok {
			b.Fatal("no identity")
		}
	}
}
