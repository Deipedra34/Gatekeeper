package middleware

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/accesscontrol"
	"gatekeeper/internal/config"
	"gatekeeper/internal/introspection"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/ratelimiter"
	"gatekeeper/internal/ratelimiter/store"
)

const (
	goodToken = "opaque-good-7d2f1c"
	idpSecret = "idp-client-secret"
)

// idp is a fake introspection endpoint answering from a token table.
type idp struct {
	srv    *httptest.Server
	calls  atomic.Int32
	mu     sync.Mutex
	tokens map[string]map[string]any
	down   atomic.Bool
}

func newIdP(t testing.TB) *idp {
	t.Helper()
	f := &idp{tokens: map[string]map[string]any{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		if f.down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = r.ParseForm()
		f.mu.Lock()
		resp, ok := f.tokens[r.PostForm.Get("token")]
		f.mu.Unlock()
		if !ok {
			resp = map[string]any{"active": false}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(f.srv.Close)
	exp := time.Now().Add(time.Hour).Unix()
	f.tokens[goodToken] = map[string]any{"active": true, "sub": "alice", "scope": "orders:read", "aud": "gatekeeper", "exp": exp, "plan": "premium"}
	f.tokens["no-scope"] = map[string]any{"active": true, "sub": "bob", "scope": "profile", "aud": "gatekeeper", "exp": exp}
	f.tokens["wrong-aud"] = map[string]any{"active": true, "sub": "carol", "scope": "orders:read", "aud": "billing", "exp": exp}
	f.tokens["expired"] = map[string]any{"active": true, "sub": "dave", "scope": "orders:read", "aud": "gatekeeper", "exp": time.Now().Add(-time.Minute).Unix()}
	f.tokens["no-sub"] = map[string]any{"active": true, "client_id": "app", "scope": "orders:read", "aud": "gatekeeper", "exp": exp}
	return f
}

// introspectionConfig is auth on, with API key "k" and f as the
// introspection endpoint, after edit.
func introspectionConfig(t *testing.T, f *idp, edit ...func(*config.IntrospectionConfig)) config.AuthConfig {
	t.Helper()
	t.Setenv("TEST_IDP_SECRET", idpSecret)
	ic := config.IntrospectionConfig{
		Endpoint: f.srv.URL, AllowInsecureHTTP: true, ClientID: "gk", ClientSecretEnv: "TEST_IDP_SECRET",
		RequiredScopes: []string{"orders:read"}, RequiredAudience: "gatekeeper", TierClaim: "plan",
		ForwardClaims: map[string]string{"sub": "X-Auth-Subject", "scope": "X-Auth-Scope"},
	}
	for _, e := range edit {
		e(&ic)
	}
	return config.AuthConfig{Enabled: true, Header: "X-API-Key", APIKeys: []string{"k"}, Introspection: ic.WithDefaults()}
}

// authed is the auth middleware for cfg, every route in mode, over a
// handler that records what reached it.
type authed struct {
	h     http.Handler
	m     *metrics.Metrics
	logs  *bytes.Buffer
	mu    sync.Mutex
	seen  []*http.Request
	idOut Identity
}

func newAuthed(t *testing.T, cfg config.AuthConfig, mode string) *authed {
	t.Helper()
	in, err := introspection.New(cfg.Introspection, store.NewMemoryStore())
	require.NoError(t, err)
	t.Cleanup(in.Close)
	a := &authed{m: metrics.New(), logs: &bytes.Buffer{}}
	mw, err := Auth(cfg, func(*http.Request) string { return mode }, a.m,
		WithIntrospector(in), WithAuthLog(accesscontrol.NewLogThrottle(log.New(a.logs, "", 0), time.Second, 100)))
	require.NoError(t, err)
	a.h = mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.seen = append(a.seen, r)
		a.idOut, _ = IdentityFrom(r.Context())
		a.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	return a
}

func (a *authed) do(method, path string, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = "203.0.113.9:4000"
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	a.h.ServeHTTP(rec, req)
	return rec
}

func bearerHeader(token string) []string { return []string{"Authorization", "Bearer " + token} }

func TestIntrospectionAuth_Refusals(t *testing.T) {
	f := newIdP(t)
	a := newAuthed(t, introspectionConfig(t, f), config.AuthModeIntrospection)

	for _, tc := range []struct {
		name      string
		headers   []string
		status    int
		challenge string
	}{
		{"no token", nil, 401, `Bearer realm="gatekeeper"`},
		{"not a bearer token", []string{"Authorization", "Basic dXNlcjpwYXNz"}, 401, `Bearer realm="gatekeeper"`},
		{"inactive", bearerHeader("made-up"), 401, `Bearer realm="gatekeeper", error="invalid_token"`},
		{"expired", bearerHeader("expired"), 401, `Bearer realm="gatekeeper", error="invalid_token"`},
		{"wrong audience", bearerHeader("wrong-aud"), 401, `Bearer realm="gatekeeper", error="invalid_token"`},
		{"no identity", bearerHeader("no-sub"), 401, `Bearer realm="gatekeeper", error="invalid_token"`},
		{"missing scope", bearerHeader("no-scope"), 403, `Bearer realm="gatekeeper", error="insufficient_scope", scope="orders:read"`},
	} {
		rec := a.do(http.MethodGet, "/orders", tc.headers...)
		assert.Equal(t, tc.status, rec.Code, tc.name)
		assert.Equal(t, tc.challenge, rec.Header().Get("WWW-Authenticate"), tc.name)
		body := strings.TrimSpace(rec.Body.String())
		assert.Contains(t, []string{"unauthorized", "forbidden"}, body, "%s: a generic body that doesn't say why", tc.name)
	}
	assert.Empty(t, a.seen, "nothing got through")
	assert.EqualValues(t, 5, f.calls.Load(), "no call without a bearer token")
	assert.Equal(t, 7.0, testutil.ToFloat64(a.m.AuthRequests.WithLabelValues("introspection", "failure")))
}

func TestIntrospectionAuth_EndpointDownFailsClosed(t *testing.T) {
	f := newIdP(t)
	f.down.Store(true)
	a := newAuthed(t, introspectionConfig(t, f), config.AuthModeIntrospection)
	rec := a.do(http.MethodGet, "/orders", bearerHeader(goodToken)...)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, "5", rec.Header().Get("Retry-After"))
	assert.Empty(t, a.seen, "never let through unchecked")
	assert.Contains(t, a.logs.String(), "reason=endpoint_error")
}

func TestIntrospectionAuth_TooManyCallsFromOneAddress(t *testing.T) {
	f := newIdP(t)
	a := newAuthed(t, introspectionConfig(t, f, func(c *config.IntrospectionConfig) {
		c.PerIPRateLimit = config.IntrospectionRateLimit{RequestsPerSecond: 0.001, Burst: 2}
	}), config.AuthModeIntrospection)
	a.do(http.MethodGet, "/", bearerHeader("guess-1")...)
	a.do(http.MethodGet, "/", bearerHeader("guess-2")...)
	rec := a.do(http.MethodGet, "/", bearerHeader("guess-3")...)
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.Equal(t, "1", rec.Header().Get("Retry-After"))
	assert.EqualValues(t, 2, f.calls.Load())
}

func TestIntrospectionAuth_IdentityTierAndForwardedClaims(t *testing.T) {
	f := newIdP(t)
	a := newAuthed(t, introspectionConfig(t, f), config.AuthModeIntrospection)

	rec := a.do(http.MethodGet, "/orders", append(bearerHeader(goodToken),
		"X-Auth-Subject", "admin", "x-auth-scope", "everything")...)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Len(t, a.seen, 1)
	got := a.seen[0]
	assert.Equal(t, []string{"alice"}, got.Header.Values("X-Auth-Subject"), "the client's copy is replaced, not added to")
	assert.Equal(t, []string{"orders:read"}, got.Header.Values("X-Auth-Scope"))
	assert.Equal(t, Identity{Method: config.AuthModeIntrospection, Client: "alice", Tier: "premium", Scopes: []string{"orders:read"}}, a.idOut)
	assert.Equal(t, 1.0, testutil.ToFloat64(a.m.AuthRequests.WithLabelValues("introspection", "success")))
}

func TestIntrospectionAuth_ForwardedHeadersAreStrippedOnEveryRoute(t *testing.T) {
	f := newIdP(t)
	a := newAuthed(t, introspectionConfig(t, f), config.AuthModeAPIKey)
	rec := a.do(http.MethodGet, "/orders", "X-API-Key", "k", "X-Auth-Subject", "admin", "X-Auth-Scope", "everything")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, a.seen[0].Header.Values("X-Auth-Subject"), "even an API key route can't be sent a forged claim")
	assert.Empty(t, a.seen[0].Header.Values("X-Auth-Scope"))
	assert.Zero(t, f.calls.Load())
}

func TestIntrospectionAuth_Either(t *testing.T) {
	f := newIdP(t)
	off := newAuthed(t, introspectionConfig(t, f), config.AuthModeEither)
	assert.Equal(t, http.StatusUnauthorized, off.do(http.MethodGet, "/", bearerHeader(goodToken)...).Code,
		"without use_in_either, either routes don't introspect")
	assert.Zero(t, f.calls.Load())

	on := newAuthed(t, introspectionConfig(t, f, func(c *config.IntrospectionConfig) { c.UseInEither = true }), config.AuthModeEither)
	assert.Equal(t, http.StatusOK, on.do(http.MethodGet, "/", "X-API-Key", "k").Code)
	assert.Zero(t, f.calls.Load(), "an API key is enough: no call")
	assert.Equal(t, http.StatusOK, on.do(http.MethodGet, "/", bearerHeader(goodToken)...).Code)
	assert.Equal(t, config.AuthModeIntrospection, on.idOut.Method)
	assert.EqualValues(t, 1, f.calls.Load())
	assert.Equal(t, http.StatusForbidden, on.do(http.MethodGet, "/", bearerHeader("no-scope")...).Code, "its own refusal stands")
	assert.Equal(t, http.StatusUnauthorized, on.do(http.MethodGet, "/").Code)
}

func TestIntrospectionAuth_HealthChecksSkipIntrospection(t *testing.T) {
	f := newIdP(t)
	f.down.Store(true)
	a := newAuthed(t, introspectionConfig(t, f), config.AuthModeIntrospection)
	for _, path := range []string{"/healthz", "/health", "/livez", "/readyz"} {
		assert.Equal(t, http.StatusOK, a.do(http.MethodGet, path).Code, path)
		assert.Equal(t, http.StatusOK, a.do(http.MethodHead, path).Code, path)
	}
	assert.Zero(t, f.calls.Load(), "no introspection call, so an endpoint outage can't fail them")
	assert.Equal(t, http.StatusUnauthorized, a.do(http.MethodPost, "/healthz").Code, "only GET and HEAD")
	assert.Equal(t, http.StatusUnauthorized, a.do(http.MethodGet, "/healthz/details").Code, "only the exact paths")
	assert.Equal(t, http.StatusUnauthorized, a.do(http.MethodGet, "/_dashboard").Code)
	assert.Zero(t, testutil.ToFloat64(a.m.AuthRequests.WithLabelValues("introspection", "success")), "not counted as successes")
}

func TestIntrospectionAuth_TokensNeverLogged(t *testing.T) {
	f := newIdP(t)
	a := newAuthed(t, introspectionConfig(t, f), config.AuthModeIntrospection)
	for _, tok := range []string{"secret-guess-1", "no-scope", goodToken} {
		a.do(http.MethodGet, "/orders?x=1", bearerHeader(tok)...)
	}
	logs := a.logs.String()
	assert.Contains(t, logs, `auth: introspection: refused GET "/orders" reason=inactive source=203.0.113.9 cache=miss`)
	assert.Contains(t, logs, "reason=insufficient_scope")
	for _, tok := range []string{"secret-guess-1", "no-scope", goodToken, idpSecret, "x=1"} {
		assert.NotContains(t, logs, tok)
	}
}

func TestRateLimit_IntrospectedClientsByIdentityAndTier(t *testing.T) {
	f := newIdP(t)
	exp := time.Now().Add(time.Hour).Unix()
	f.tokens["bob-token"] = map[string]any{"active": true, "sub": "bob", "scope": "orders:read", "aud": "gatekeeper", "exp": exp}
	cfg := introspectionConfig(t, f)
	in, err := introspection.New(cfg.Introspection, store.NewMemoryStore())
	require.NoError(t, err)
	defer in.Close()
	m := metrics.New()
	auth, err := Auth(cfg, func(*http.Request) string { return config.AuthModeIntrospection }, m, WithIntrospector(in))
	require.NoError(t, err)

	st := store.NewMemoryStore()
	defer st.Close()
	limiters := map[string]ratelimiter.Limiter{}
	for tier, burst := range map[string]int64{"default": 1, "premium": 3} {
		limiters[tier], err = ratelimiter.New("token_bucket", st, ratelimiter.Rule{Rate: 0.0001, Burst: burst})
		require.NoError(t, err)
	}
	rl := RateLimit(config.RateLimitConfig{Algorithm: "token_bucket", Scope: "ip"}, limiters, m)
	h := Chain(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}), auth, rl)

	send := func(token string) int {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "203.0.113.9:1"
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 3; i++ {
		assert.Equal(t, http.StatusOK, send(goodToken), "alice's plan claim puts her in premium")
	}
	assert.Equal(t, http.StatusTooManyRequests, send(goodToken))
	assert.Equal(t, http.StatusOK, send("bob-token"), "bob, from the same address, has his own bucket")
	assert.Equal(t, http.StatusTooManyRequests, send("bob-token"), "in the default tier")
	assert.Equal(t, 3.0, testutil.ToFloat64(m.RequestsAllowed.WithLabelValues("introspection:alice", "premium")))
}
