package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gatekeeper/internal/config"
	"gatekeeper/internal/introspection"
	"gatekeeper/internal/ratelimiter/store"
)

// BenchmarkIntrospectionAuth_CachedToken is the whole auth decision for a
// token already in the cache: the lookup, the policy checks, the
// identity, and the forwarded claims — the per-request cost once a
// client's token has been introspected.
//
// Run with: go test ./internal/middleware -run '^$' -bench IntrospectionAuth -benchmem
func BenchmarkIntrospectionAuth_CachedToken(b *testing.B) {
	f := newIdP(b)
	b.Setenv("TEST_IDP_SECRET", idpSecret)
	cfg := config.AuthConfig{Enabled: true, Header: "X-API-Key", Introspection: config.IntrospectionConfig{
		Endpoint: f.srv.URL, AllowInsecureHTTP: true, ClientID: "gk", ClientSecretEnv: "TEST_IDP_SECRET",
		RequiredScopes: []string{"orders:read"}, RequiredAudience: "gatekeeper", TierClaim: "plan",
		ForwardClaims: map[string]string{"sub": "X-Auth-Subject"},
	}.WithDefaults()}
	st := store.NewMemoryStore()
	b.Cleanup(func() { _ = st.Close() })
	in, err := introspection.New(cfg.Introspection, st)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(in.Close)
	mw, err := Auth(cfg, func(*http.Request) string { return config.AuthModeIntrospection }, nil, WithIntrospector(in))
	if err != nil {
		b.Fatal(err)
	}
	h := mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	send := func() int {
		req := httptest.NewRequest(http.MethodGet, "/orders", nil)
		req.RemoteAddr = "203.0.113.9:1"
		req.Header.Set("Authorization", "Bearer "+goodToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if send() != http.StatusOK { // primes the cache
		b.Fatal("not accepted")
	}
	calls := f.calls.Load()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if send() != http.StatusOK {
			b.Fatal("not accepted")
		}
	}
	b.StopTimer()
	if f.calls.Load() != calls {
		b.Fatal("a cached token caused a call")
	}
}
