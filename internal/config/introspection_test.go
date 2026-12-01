package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// introspectionYAML is auth on with an introspection section (indented
// under auth.introspection) and one "/api" route with auth_mode mode.
func introspectionYAML(mode, section string) string {
	return `
rate_limit:
  tiers:
    default: {requests_per_second: 10, burst: 10}
    premium: {requests_per_second: 100, burst: 100}
auth:
  enabled: true
  api_keys: [k]
  introspection:
` + section + `
routes:
  - path_prefix: "/api"
    target: "http://localhost:9000"
    auth_mode: ` + mode + "\n"
}

const minimalIntrospection = `    endpoint: "https://auth.example.com/introspect"
    client_id: gatekeeper
    client_secret_env: TEST_INTROSPECTION_SECRET`

func TestIntrospection_Defaults(t *testing.T) {
	t.Setenv("TEST_INTROSPECTION_SECRET", "s3cret")
	cfg, err := loadYAML(t, introspectionYAML("introspection", minimalIntrospection))
	require.NoError(t, err)
	assert.Equal(t, AuthModeIntrospection, cfg.Routes[0].AuthMode)
	i := cfg.Auth.Introspection
	assert.True(t, i.Configured())
	assert.Equal(t, 2*time.Second, i.Timeout.Duration)
	assert.Equal(t, 30*time.Second, i.CacheTTL.Duration)
	assert.Zero(t, i.NegativeCacheTTL.Duration, "negative caching is off by default")
	assert.Equal(t, IntrospectionFailClosed, i.OnError, "fail closed by default")
	assert.Equal(t, 5*time.Minute, i.MaxStale.Duration)
	assert.Equal(t, IntrospectionIdentitySub, i.IdentityField)
	assert.EqualValues(t, 64<<10, i.MaxResponseBytes)
	assert.Equal(t, 5, i.CircuitBreaker.FailureThreshold)
	assert.Equal(t, 10.0, i.PerIPRateLimit.RequestsPerSecond)
	assert.False(t, i.UseInEither)
	assert.False(t, i.Insecure())

	secret, err := i.ClientSecret()
	require.NoError(t, err)
	assert.Equal(t, "s3cret", secret)
}

func TestIntrospection_NotNeededWithoutARouteUsingIt(t *testing.T) {
	cfg, err := loadYAML(t, minimalRoutes)
	require.NoError(t, err)
	assert.False(t, cfg.Auth.Introspection.Configured())

	_, err = loadYAML(t, introspectionYAML("introspection", ""))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "auth.introspection.endpoint is required")
}

func TestIntrospection_ClientSecretSources(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "secret")
	require.NoError(t, os.WriteFile(file, []byte("from-a-file\r\n"), 0o600))
	i := IntrospectionConfig{ClientSecretFile: file}
	secret, err := i.ClientSecret()
	require.NoError(t, err)
	assert.Equal(t, "from-a-file", secret, "one trailing line ending is dropped")

	t.Setenv("TEST_SECRET_ENV", "from-the-env")
	secret, err = IntrospectionConfig{ClientSecretEnv: "TEST_SECRET_ENV"}.ClientSecret()
	require.NoError(t, err)
	assert.Equal(t, "from-the-env", secret)

	empty := filepath.Join(dir, "empty")
	require.NoError(t, os.WriteFile(empty, []byte("\n"), 0o600))
	big := filepath.Join(dir, "big")
	require.NoError(t, os.WriteFile(big, []byte(strings.Repeat("x", 5000)), 0o600))
	for _, tc := range []struct {
		cfg  IntrospectionConfig
		want string
	}{
		{IntrospectionConfig{}, "client_secret_env or client_secret_file is required"},
		{IntrospectionConfig{ClientSecretEnv: "A", ClientSecretFile: file}, "set only one"},
		{IntrospectionConfig{ClientSecretEnv: "TEST_UNSET_SECRET_ENV"}, "TEST_UNSET_SECRET_ENV named by client_secret_env is empty or unset"},
		{IntrospectionConfig{ClientSecretFile: filepath.Join(dir, "missing")}, "client_secret_file"},
		{IntrospectionConfig{ClientSecretFile: empty}, "is empty"},
		{IntrospectionConfig{ClientSecretFile: big}, "larger than 4096 bytes"},
	} {
		_, err := tc.cfg.ClientSecret()
		require.Error(t, err)
		assert.Contains(t, err.Error(), tc.want)
		assert.NotContains(t, err.Error(), "from-a-file", "errors never quote a secret")
	}
}

func TestIntrospection_EndpointMustBeHTTPS(t *testing.T) {
	t.Setenv("TEST_INTROSPECTION_SECRET", "s3cret")
	section := func(endpoint, extra string) string {
		return `    endpoint: "` + endpoint + `"
    client_id: gatekeeper
    client_secret_env: TEST_INTROSPECTION_SECRET
` + extra
	}
	for _, tc := range []struct {
		endpoint, extra, want string
	}{
		{"http://auth.example.com/introspect", "", "must use https"},
		{"ftp://auth.example.com/introspect", "", `got scheme "ftp"`},
		{"https:///introspect", "", "must include a host"},
		{"https://user:pass@auth.example.com/introspect", "", "must not carry credentials"},
		{"https://auth.example.com/introspect#x", "", "must not have a fragment"},
		{"/introspect", "", "must be an https URL"},
	} {
		_, err := loadYAML(t, introspectionYAML("introspection", section(tc.endpoint, tc.extra)))
		require.Error(t, err, tc.endpoint)
		assert.Contains(t, err.Error(), tc.want, tc.endpoint)
	}

	cfg, err := loadYAML(t, introspectionYAML("introspection", section("http://localhost:9000/introspect", "    allow_insecure_http: true")))
	require.NoError(t, err, "plain http only with an explicit opt-in")
	assert.True(t, cfg.Auth.Introspection.Insecure())
}

func TestIntrospection_RejectsBadSettings(t *testing.T) {
	t.Setenv("TEST_INTROSPECTION_SECRET", "s3cret")
	for _, tc := range []struct {
		extra, want string
	}{
		{"    identity_field: email", "identity_field must be sub, client_id, or username"},
		{"    on_error: fail_open", "on_error must be fail_closed or stale_while_error"},
		{"    timeout: 1m", "timeout must be above 0 and at most 30s"},
		{"    cache_ttl: 500ms", "cache_ttl must be between 1s and 1h"},
		{"    cache_ttl: 2h", "cache_ttl must be between 1s and 1h"},
		{"    negative_cache_ttl: 10m", "negative_cache_ttl must be between 0 and 5m"},
		{"    max_stale: 2h", "max_stale must be above 0 and at most 1h"},
		{"    max_response_bytes: 10485760", "max_response_bytes must be between 1 and"},
		{"    required_scopes: ['']", "required_scopes[0] is empty"},
		{"    tier_scopes: [{scope: x, tier: gold}]", `tier "gold" is not a configured rate_limit tier`},
	} {
		_, err := loadYAML(t, introspectionYAML("introspection", minimalIntrospection+"\n"+tc.extra))
		require.Error(t, err, tc.extra)
		assert.Contains(t, err.Error(), tc.want, tc.extra)
	}

	_, err := loadYAML(t, introspectionYAML("introspection", `    endpoint: "https://auth.example.com/introspect"
    client_secret_env: TEST_INTROSPECTION_SECRET`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "client_id is required")
}

func TestIntrospection_ForwardClaimsHeaders(t *testing.T) {
	t.Setenv("TEST_INTROSPECTION_SECRET", "s3cret")
	cfg, err := loadYAML(t, introspectionYAML("introspection", minimalIntrospection+`
    forward_claims: {sub: X-Auth-Subject, scope: x-auth-scope}`))
	require.NoError(t, err)
	assert.Len(t, cfg.Auth.Introspection.ForwardClaims, 2)

	for _, tc := range []struct {
		claims, want string
	}{
		{"{sub: Authorization}", "carries credentials"},
		{"{sub: Cookie}", "carries credentials"},
		{"{sub: X-API-Key}", "carries credentials"},
		{"{sub: X-Forwarded-For}", "forwarding headers are controlled"},
		{"{sub: Connection}", "hop-by-hop"},
		{"{sub: 'bad header'}", "not a valid header name"},
		{"{sub: X-Who, client_id: x-who}", "already forwards claim"},
	} {
		_, err := loadYAML(t, introspectionYAML("introspection", minimalIntrospection+"\n    forward_claims: "+tc.claims))
		require.Error(t, err, tc.claims)
		assert.Contains(t, err.Error(), tc.want, tc.claims)
	}
}

func TestIntrospection_EitherNeedsJWTOrIntrospection(t *testing.T) {
	t.Setenv("TEST_INTROSPECTION_SECRET", "s3cret")
	_, err := loadYAML(t, introspectionYAML("either", minimalIntrospection))
	require.Error(t, err, "an either route without use_in_either still needs JWT config")
	assert.Contains(t, err.Error(), "auth.jwt.algorithm is required")

	cfg, err := loadYAML(t, introspectionYAML("either", minimalIntrospection+"\n    use_in_either: true"))
	require.NoError(t, err, "introspected tokens can stand in for JWTs")
	assert.True(t, cfg.Auth.Introspection.UseInEither)
}

func TestIntrospection_UnknownAuthModeListsIt(t *testing.T) {
	_, err := loadYAML(t, introspectionYAML("oauth", ""))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "api_key, jwt, mtls, introspection, either")
}
