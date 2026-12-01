package config

import (
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeConfig(t *testing.T, contents string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o644))
	return path
}

func TestLoad_ValidMinimalConfig(t *testing.T) {
	path := writeConfig(t, `
rate_limit:
  algorithm: token_bucket
  scope: ip
  tiers:
    default:
      requests_per_second: 5
      burst: 10
routes:
  - path_prefix: "/api"
    target: "http://localhost:9000"
`)

	cfg, err := Load(path)
	require.NoError(t, err)

	assert.Equal(t, ":8080", cfg.Server.ListenAddr, "unset server fields should get defaults")
	assert.Equal(t, 10*time.Second, cfg.Server.ReadTimeout.Duration)
	assert.Equal(t, "memory", cfg.Storage.Backend, "backend should default to memory")
	assert.Equal(t, "/metrics", cfg.Metrics.Path)

	assert.Equal(t, 5*time.Second, cfg.Proxy.Timeout.Duration, "proxy timeout should default to 5s")
	assert.Equal(t, 3, cfg.Proxy.Retry.MaxRetries, "max_retries should default to 3")
	assert.Equal(t, 100*time.Millisecond, cfg.Proxy.Retry.BaseBackoff.Duration)
	assert.Equal(t, 2*time.Second, cfg.Proxy.Retry.MaxBackoff.Duration)
}

func TestLoad_ProxyTimeoutAndRetryAreConfigurable(t *testing.T) {
	path := writeConfig(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
proxy:
  timeout: 2s
  retry:
    max_retries: 5
    base_backoff: 50ms
    max_backoff: 1s
`)

	cfg, err := Load(path)
	require.NoError(t, err)

	assert.Equal(t, 2*time.Second, cfg.Proxy.Timeout.Duration)
	assert.Equal(t, 5, cfg.Proxy.Retry.MaxRetries)
	assert.Equal(t, 50*time.Millisecond, cfg.Proxy.Retry.BaseBackoff.Duration)
	assert.Equal(t, time.Second, cfg.Proxy.Retry.MaxBackoff.Duration)
}

func TestLoad_RejectsMaxBackoffBelowBaseBackoff(t *testing.T) {
	path := writeConfig(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
proxy:
  retry:
    base_backoff: 1s
    max_backoff: 500ms
`)

	_, err := Load(path)
	assert.ErrorContains(t, err, "max_backoff")
}

func TestLoad_RejectsNegativeMaxRetries(t *testing.T) {
	path := writeConfig(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
proxy:
  retry:
    max_retries: -1
`)

	_, err := Load(path)
	assert.ErrorContains(t, err, "max_retries")
}

func TestLoad_DurationsParseFromHumanStrings(t *testing.T) {
	path := writeConfig(t, `
server:
  listen_addr: ":9090"
  read_timeout: 5s
rate_limit:
  tiers:
    default:
      requests_per_second: 1
      burst: 1
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
`)

	cfg, err := Load(path)
	require.NoError(t, err)
	assert.Equal(t, 5*time.Second, cfg.Server.ReadTimeout.Duration)
}

func TestLoad_RejectsUnknownAlgorithm(t *testing.T) {
	path := writeConfig(t, `
rate_limit:
  algorithm: leaky_bucket
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
`)

	_, err := Load(path)
	assert.ErrorContains(t, err, "algorithm")
}

func TestLoad_RejectsMissingRoutes(t *testing.T) {
	path := writeConfig(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
`)

	_, err := Load(path)
	assert.ErrorContains(t, err, "route")
}

func TestLoad_RejectsRedisBackendWithoutAddr(t *testing.T) {
	path := writeConfig(t, `
storage:
  backend: redis
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
`)

	_, err := Load(path)
	assert.ErrorContains(t, err, "redis")
}

func TestLoad_RejectsHeaderScopeWithoutHeaderName(t *testing.T) {
	path := writeConfig(t, `
rate_limit:
  scope: header
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
`)

	_, err := Load(path)
	assert.ErrorContains(t, err, "header_name")
}

func TestLoad_RejectsAuthEnabledWithoutKeys(t *testing.T) {
	path := writeConfig(t, `
auth:
  enabled: true
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
`)

	_, err := Load(path)
	assert.ErrorContains(t, err, "api_keys")
}

func TestLoad_MissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "does-not-exist.yaml"))
	assert.Error(t, err)
}

func TestLoad_RouteCacheDefaultsToEnabledWithSixtySecondTTL(t *testing.T) {
	path := writeConfig(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
`)

	cfg, err := Load(path)
	require.NoError(t, err)

	require.True(t, cfg.Routes[0].Cache.IsEnabled(), "cache should be enabled by default")
	assert.Equal(t, 60*time.Second, cfg.Routes[0].Cache.TTL.Duration, "cache ttl should default to 60s")
}

func TestLoad_RouteCacheCanBeDisabledAndTTLOverridden(t *testing.T) {
	path := writeConfig(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/api"
    target: "http://localhost:9000"
    cache:
      enabled: false
  - path_prefix: "/"
    target: "http://localhost:9001"
    cache:
      ttl: 30s
`)

	cfg, err := Load(path)
	require.NoError(t, err)

	assert.False(t, cfg.Routes[0].Cache.IsEnabled(), "explicitly disabled route should opt out of caching")
	assert.True(t, cfg.Routes[1].Cache.IsEnabled())
	assert.Equal(t, 30*time.Second, cfg.Routes[1].Cache.TTL.Duration)
}

func TestLoad_RejectsNegativeCacheTTL(t *testing.T) {
	path := writeConfig(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
    cache:
      ttl: -5s
`)

	_, err := Load(path)
	assert.ErrorContains(t, err, "cache.ttl")
}

func TestLoad_RouteCircuitBreakerDefaults(t *testing.T) {
	path := writeConfig(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
`)

	cfg, err := Load(path)
	require.NoError(t, err)

	cb := cfg.Routes[0].CircuitBreaker
	require.True(t, cb.IsEnabled(), "circuit breaker should be enabled by default")
	assert.Equal(t, 5, cb.FailureThreshold)
	assert.Equal(t, 30*time.Second, cb.OpenDuration.Duration)
	assert.Equal(t, 1, cb.HalfOpenMaxRequests)
	assert.Equal(t, 1, cb.HalfOpenSuccessesToClose)
	assert.Equal(t, 1, cb.HalfOpenFailuresToReopen)
}

func TestLoad_RouteCircuitBreakerCanBeDisabledAndTuned(t *testing.T) {
	path := writeConfig(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/api"
    target: "http://localhost:9000"
    circuit_breaker:
      enabled: false
  - path_prefix: "/"
    target: "http://localhost:9001"
    circuit_breaker:
      failure_threshold: 10
      open_duration: 15s
      half_open_max_requests: 3
      half_open_successes_to_close: 2
      half_open_failures_to_reopen: 2
`)

	cfg, err := Load(path)
	require.NoError(t, err)

	assert.False(t, cfg.Routes[0].CircuitBreaker.IsEnabled())

	cb := cfg.Routes[1].CircuitBreaker
	assert.True(t, cb.IsEnabled())
	assert.Equal(t, 10, cb.FailureThreshold)
	assert.Equal(t, 15*time.Second, cb.OpenDuration.Duration)
	assert.Equal(t, 3, cb.HalfOpenMaxRequests)
	assert.Equal(t, 2, cb.HalfOpenSuccessesToClose)
	assert.Equal(t, 2, cb.HalfOpenFailuresToReopen)
}

func TestLoad_RejectsNegativeCircuitBreakerFields(t *testing.T) {
	cases := []struct {
		name  string
		field string
	}{
		{"failure_threshold: -1", "failure_threshold"},
		{"open_duration: -5s", "open_duration"},
		{"half_open_max_requests: -1", "half_open_max_requests"},
		{"half_open_successes_to_close: -1", "half_open_successes_to_close"},
		{"half_open_failures_to_reopen: -1", "half_open_failures_to_reopen"},
	}

	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			path := writeConfig(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
    circuit_breaker:
      `+tc.name+`
`)
			_, err := Load(path)
			assert.ErrorContains(t, err, tc.field)
		})
	}
}

func TestLoad_RouteAuthModeDefaultsToAPIKey(t *testing.T) {
	path := writeConfig(t, `
auth:
  enabled: true
  api_keys: ["k"]
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
`)

	cfg, err := Load(path)
	require.NoError(t, err)
	assert.Equal(t, AuthModeAPIKey, cfg.Routes[0].AuthMode, "existing configs keep API key auth")
	assert.Equal(t, "sub", cfg.Auth.JWT.ClientIDClaim)
	assert.Equal(t, AuthModeAPIKey, Route{}.EffectiveAuthMode())
}

const jwtRouteConfig = `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
    auth_mode: %s
auth:
  enabled: true
%s
`

func TestLoad_JWTConfigValidation(t *testing.T) {
	const goodSecret = "0123456789abcdef0123456789abcdef"
	t.Setenv("GATEKEEPER_TEST_JWT_SECRET", goodSecret)

	cases := []struct {
		name    string
		mode    string
		auth    string
		wantErr string // "" = valid
	}{
		{"hs256 with secret", "jwt", "  jwt: {algorithm: HS256, secret: " + goodSecret + "}", ""},
		{"hs256 with secret_env", "jwt", "  jwt: {algorithm: HS256, secret_env: GATEKEEPER_TEST_JWT_SECRET}", ""},
		{"rs256 with key file", "jwt", "  jwt: {algorithm: RS256, public_key_file: key.pem}", ""},
		{"either without api keys", "either", "  jwt: {algorithm: HS256, secret: " + goodSecret + "}", ""},
		{"unknown auth mode", "oauth", "  api_keys: [k]", "auth_mode"},
		{"jwt route without jwt config", "jwt", "", "auth.jwt.algorithm is required"},
		{"unsupported algorithm", "jwt", "  jwt: {algorithm: none}", "HS256 or RS256"},
		{"short secret", "jwt", "  jwt: {algorithm: HS256, secret: too-short}", "at least 32 bytes"},
		{"missing secret", "jwt", "  jwt: {algorithm: HS256}", "secret or secret_env"},
		{"both secret sources", "jwt", "  jwt: {algorithm: HS256, secret: " + goodSecret + ", secret_env: X}", "only one"},
		{"unset secret_env", "jwt", "  jwt: {algorithm: HS256, secret_env: GATEKEEPER_TEST_UNSET_VAR}", "GATEKEEPER_TEST_UNSET_VAR"},
		{"rs256 without key file", "jwt", "  jwt: {algorithm: RS256}", "public_key_file is required"},
		{"rs256 with secret", "jwt", "  jwt: {algorithm: RS256, public_key_file: k.pem, secret: " + goodSecret + "}", "only used with HS256"},
		{"hs256 with key file", "jwt", "  jwt: {algorithm: HS256, secret: " + goodSecret + ", public_key_file: k.pem}", "only used with RS256"},
		{"negative leeway", "jwt", "  jwt: {algorithm: HS256, secret: " + goodSecret + ", leeway: -1s}", "leeway"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, fmt.Sprintf(jwtRouteConfig, tc.mode, tc.auth))
			_, err := Load(path)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestLoad_SecretNeverAppearsInErrors(t *testing.T) {
	path := writeConfig(t, fmt.Sprintf(jwtRouteConfig, "jwt", "  jwt: {algorithm: HS256, secret: hunter2-short}"))
	_, err := Load(path)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "hunter2")
}

func TestLoad_JWTRouteAllowedWhenAuthDisabled(t *testing.T) {
	path := writeConfig(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
    auth_mode: jwt
`)
	_, err := Load(path)
	assert.NoError(t, err, "auth.enabled is the master switch; with it off no JWT settings are needed")
}

func TestLoad_RouteWebSocketDefaults(t *testing.T) {
	path := writeConfig(t, `
routes:
  - path_prefix: "/api"
    target: "http://localhost:9000"
`)
	cfg, err := Load(path)
	require.NoError(t, err)

	rt := cfg.Routes[0]
	assert.True(t, rt.WebSocketEnabled(), "existing routes accept WebSocket upgrades without config changes")
	assert.Equal(t, DefaultWSIdleTimeout, rt.WSIdleTimeout.Duration)
	assert.Zero(t, rt.WSMaxConnections, "no route cap by default")
	assert.Zero(t, rt.WSMaxConnectionsPerClient, "no per-client cap by default")
	assert.Empty(t, rt.WSAllowedOrigins, "any origin by default")
}

func TestLoad_RouteWebSocketSettings(t *testing.T) {
	path := writeConfig(t, `
routes:
  - path_prefix: "/ws"
    target: "http://localhost:9000"
    websocket: true
    ws_idle_timeout: 90s
    ws_max_connections: 500
    ws_max_connections_per_client: 5
    ws_allowed_origins: ["https://app.example.com"]
  - path_prefix: "/api"
    target: "http://localhost:9000"
    websocket: false
`)
	cfg, err := Load(path)
	require.NoError(t, err)

	ws := cfg.Routes[0]
	assert.True(t, ws.WebSocketEnabled())
	assert.Equal(t, 90*time.Second, ws.EffectiveWSIdleTimeout())
	assert.Equal(t, 500, ws.WSMaxConnections)
	assert.Equal(t, 5, ws.WSMaxConnectionsPerClient)
	assert.Equal(t, []string{"https://app.example.com"}, ws.WSAllowedOrigins)
	assert.False(t, cfg.Routes[1].WebSocketEnabled())
}

func TestLoad_RejectsInvalidWebSocketSettings(t *testing.T) {
	for field, value := range map[string]string{
		"ws_idle_timeout":               "-1s",
		"ws_max_connections":            "-1",
		"ws_max_connections_per_client": "-1",
		"ws_allowed_origins":            `[""]`,
	} {
		t.Run(field, func(t *testing.T) {
			path := writeConfig(t, fmt.Sprintf(`
routes:
  - path_prefix: "/ws"
    target: "http://localhost:9000"
    %s: %s
`, field, value))
			_, err := Load(path)
			require.Error(t, err)
			assert.Contains(t, err.Error(), field)
		})
	}
}

func TestRoute_WebSocketHelpersWithoutLoad(t *testing.T) {
	var rt Route // built directly, as tests do, bypassing applyDefaults
	assert.True(t, rt.WebSocketEnabled())
	assert.Equal(t, DefaultWSIdleTimeout, rt.EffectiveWSIdleTimeout())
}

func TestLoad_ShippedConfigsAreValid(t *testing.T) {
	// Secrets come from the environment docker-compose.yml sets, never
	// from the files themselves.
	t.Setenv("GATEKEEPER_INTROSPECTION_SECRET", "test-secret")
	paths, err := filepath.Glob("../../configs/*.yaml")
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	for _, p := range paths {
		t.Run(filepath.Base(p), func(t *testing.T) {
			_, err := Load(p)
			require.NoError(t, err)
		})
	}
}

func TestLoad_TLSDisabledByDefault(t *testing.T) {
	cfg, err := Load(writeConfig(t, `
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
`))
	require.NoError(t, err)
	assert.False(t, cfg.TLS.Enabled)
	assert.Equal(t, ClientAuthNone, cfg.TLS.ClientAuth)
	assert.Equal(t, "1.2", cfg.TLS.MinVersion)
	assert.Equal(t, IdentityFieldCN, cfg.Auth.MTLS.IdentityField)
	assert.False(t, cfg.Routes[0].BackendTLS.Enabled)
}

func TestLoad_TLSSettings(t *testing.T) {
	cfg, err := Load(writeConfig(t, `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
    premium: {requests_per_second: 10, burst: 10}
auth:
  enabled: true
  mtls:
    identity_field: san_dns
    tiers:
      premium: {ou: ["gold"], cn: ["acme"]}
routes:
  - path_prefix: "/"
    target: "https://backend.internal:9443"
    auth_mode: mtls
    backend_tls:
      enabled: true
      ca_file: ca.pem
      client_cert_file: c.pem
      client_key_file: k.pem
      server_name: backend.internal
tls:
  enabled: true
  cert_file: server.pem
  key_file: server-key.pem
  min_version: "1.2"
  cipher_suites: ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"]
  client_auth: require_and_verify
  client_ca_file: ca.pem
  redirect_http_port: 8081
  hsts: {enabled: true, include_subdomains: true}
`))
	require.NoError(t, err)
	assert.Equal(t, uint16(tls.VersionTLS12), cfg.TLS.MinTLSVersion())
	ids, err := cfg.TLS.CipherSuiteIDs()
	require.NoError(t, err)
	assert.Equal(t, []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}, ids)
	assert.Equal(t, tls.RequireAndVerifyClientCert, cfg.TLS.ClientAuthType())
	assert.True(t, cfg.TLS.VerifiesClientCerts())
	assert.Equal(t, "max-age=31536000; includeSubDomains", cfg.TLS.HSTS.HeaderValue())
	assert.Equal(t, 30*time.Second, cfg.TLS.ReloadInterval.Duration)
	assert.Equal(t, "san_dns", cfg.Auth.MTLS.IdentityField)
}

func TestLoad_RejectsContradictoryTLSConfig(t *testing.T) {
	const base = `
rate_limit:
  tiers:
    default: {requests_per_second: 1, burst: 1}
auth:
  enabled: true
  api_keys: [k]
%s
routes:
  - path_prefix: "/"
    target: "%s"
%s
tls:
%s
`
	tlsOn := "  enabled: true\n  cert_file: s.pem\n  key_file: s-key.pem\n"
	cases := []struct {
		name, auth, target, route, tls, wantErr string
	}{
		{"enabled without cert", "", "http://b", "", "  enabled: true", "cert_file and tls.key_file"},
		{"enabled without key", "", "http://b", "", "  enabled: true\n  cert_file: s.pem", "cert_file and tls.key_file"},
		{"tls 1.1", "", "http://b", "", tlsOn + "  min_version: \"1.1\"", "min_version"},
		{"unknown cipher", "", "http://b", "", tlsOn + "  cipher_suites: [NOPE]", "unknown cipher suite"},
		{"insecure cipher", "", "http://b", "", tlsOn + "  cipher_suites: [TLS_RSA_WITH_RC4_128_SHA]", "insecure"},
		{"tls13 cipher", "", "http://b", "", tlsOn + "  cipher_suites: [TLS_AES_128_GCM_SHA256]", "TLS 1.3 suite"},
		{"ciphers with tls13 min", "", "http://b", "", tlsOn + "  min_version: \"1.3\"\n  cipher_suites: [TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256]", "no effect"},
		{"ciphers without http2 suite", "", "http://b", "", tlsOn + "  cipher_suites: [TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256]", "HTTP/2 requires"},
		{"unknown client_auth", "", "http://b", "", tlsOn + "  client_auth: sometimes", "tls.client_auth must be"},
		{"verify without CA", "", "http://b", "", tlsOn + "  client_auth: require_and_verify", "client_ca_file"},
		{"client_auth without tls", "", "http://b", "", "  client_auth: require", "tls.enabled is false"},
		{"redirect without tls", "", "http://b", "", "  redirect_http_port: 8081", "tls.enabled is false"},
		{"hsts without tls", "", "http://b", "", "  hsts: {enabled: true}", "tls.enabled is false"},
		{"redirect on listen port", "", "http://b", "", tlsOn + "  redirect_http_port: 8080", "same port"},
		{"mtls route without tls", "", "http://b", "    auth_mode: mtls", "  enabled: false", "auth_mode mtls"},
		{"mtls route without verification", "", "http://b", "    auth_mode: mtls", tlsOn + "  client_auth: require", "auth_mode mtls"},
		{"bad identity field", "  mtls: {identity_field: email}", "http://b", "", "  enabled: false", "identity_field"},
		{"unknown mtls tier", "  mtls: {tiers: {gold: {cn: [x]}}}", "http://b", "", "  enabled: false", "no such tier"},
		{"backend_tls on http target", "", "http://b", "    backend_tls: {enabled: true}", "  enabled: false", "https://"},
		{"backend_tls half client cert", "", "https://b", "    backend_tls: {enabled: true, client_cert_file: c.pem}", "  enabled: false", "set together"},
		{"backend_tls settings while disabled", "", "https://b", "    backend_tls: {ca_file: ca.pem}", "  enabled: false", "enabled is false"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, fmt.Sprintf(base, tc.auth, tc.target, tc.route, tc.tls)))
			require.Error(t, err)
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestLoad_EitherRouteSatisfiedByMTLSWithoutJWT(t *testing.T) {
	_, err := Load(writeConfig(t, `
auth:
  enabled: true
routes:
  - path_prefix: "/"
    target: "http://b"
    auth_mode: either
tls:
  enabled: true
  cert_file: s.pem
  key_file: s-key.pem
  client_auth: verify_if_given
  client_ca_file: ca.pem
`))
	require.NoError(t, err, "either needs no JWT config when verified client certificates can satisfy it")
}

func TestLoad_TracingDefaultsAndValidation(t *testing.T) {
	cfg, err := Load(writeConfig(t, `
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
`))
	require.NoError(t, err)
	assert.False(t, cfg.Tracing.Enabled, "tracing is off by default")
	assert.Equal(t, TraceExporterOTLPGRPC, cfg.Tracing.Exporter)
	assert.Equal(t, "gatekeeper", cfg.Tracing.ServiceName)
	assert.Equal(t, 1.0, cfg.Tracing.EffectiveSampleRatio())

	cfg, err = Load(writeConfig(t, `
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
tracing:
  enabled: true
  exporter: otlp_http
  endpoint: "http://collector:4318"
  insecure: true
  service_name: edge
  sample_ratio: 0
  resource_attributes: {deployment.environment: staging}
  response_header: X-Trace-Id
`))
	require.NoError(t, err)
	assert.Equal(t, 0.0, cfg.Tracing.EffectiveSampleRatio(), "an explicit 0 is kept, not defaulted")
	assert.Equal(t, "staging", cfg.Tracing.ResourceAttributes["deployment.environment"])

	for name, block := range map[string]string{
		"bad exporter":    "exporter: jaeger_thrift",
		"ratio above one": "sample_ratio: 1.5",
		"negative ratio":  "sample_ratio: -0.1",
		"bad header name": `response_header: "X Trace"`,
		"empty attr key":  `resource_attributes: {"": x}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, `
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
tracing:
  enabled: true
  `+block+`
`))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "tracing.")
		})
	}
}

func TestLoad_RouteBackendsAndLoadBalancing(t *testing.T) {
	cfg, err := Load(writeConfig(t, `
routes:
  - path_prefix: "/single"
    target: "http://localhost:9000"
  - path_prefix: "/pool"
    lb_strategy: weighted_round_robin
    drain_timeout: 5s
    backends:
      - target: "http://a:9000"
        weight: 3
      - target: "https://b:9443"
        backend_tls: {enabled: true, server_name: b.internal}
    health_check:
      enabled: true
      path: /healthz
      expected_status: [200, 204]
  - path_prefix: "/sticky"
    lb_strategy: consistent_hash
    lb_hash_header: X-User-ID
    passive_health_check: {enabled: false}
    backends:
      - target: "http://c:9000"
      - target: "http://d:9000"
`))
	require.NoError(t, err)

	single := cfg.Routes[0]
	assert.Equal(t, []BackendConfig{{Target: "http://localhost:9000", Weight: 1, BackendTLS: &BackendTLSConfig{}}}, single.EffectiveBackends())
	assert.Equal(t, LBRoundRobin, single.EffectiveLBStrategy())
	assert.False(t, single.PassiveHealthEnabled(), "passive ejection is off for a single target")
	assert.Equal(t, DefaultDrainTimeout, single.EffectiveDrainTimeout())

	pool := cfg.Routes[1]
	bs := pool.EffectiveBackends()
	require.Len(t, bs, 2)
	assert.Equal(t, 3, bs[0].Weight)
	assert.Equal(t, 1, bs[1].Weight, "weight defaults to 1")
	assert.False(t, bs[0].BackendTLS.Enabled, "inherits the route's (empty) backend_tls")
	assert.Equal(t, "b.internal", bs[1].BackendTLS.ServerName, "a backend can override it")
	assert.True(t, pool.PassiveHealthEnabled(), "passive ejection defaults on for 2+ backends")
	assert.Equal(t, 5*time.Second, pool.EffectiveDrainTimeout())
	hc := pool.HealthCheck.WithDefaults()
	assert.Equal(t, "/healthz", hc.Path)
	assert.Equal(t, DefaultHealthCheckInterval, hc.Interval.Duration)
	assert.Equal(t, DefaultHealthyThreshold, hc.HealthyThreshold)

	assert.False(t, cfg.Routes[2].PassiveHealthEnabled())
	assert.Equal(t, "X-User-ID", cfg.Routes[2].LBHashHeader)
}

func TestLoad_RejectsInvalidBackends(t *testing.T) {
	cases := map[string]string{
		"both target and backends": `target: "http://a"
    backends: [{target: "http://b"}]`,
		"neither":                `cache: {ttl: 1s}`,
		"backend without target": `backends: [{weight: 2}]`,
		"backend not a URL":      `backends: [{target: "a:9000"}]`,
		"duplicate backend":      `backends: [{target: "http://a"}, {target: "http://a"}]`,
		"negative weight":        `backends: [{target: "http://a", weight: -1}]`,
		"unknown strategy": `backends: [{target: "http://a"}]
    lb_strategy: fastest`,
		"hash header on round robin": `backends: [{target: "http://a"}]
    lb_hash_header: X-User`,
		"health timeout above interval": `backends: [{target: "http://a"}]
    health_check: {enabled: true, interval: 1s, timeout: 2s}`,
		"health path relative": `backends: [{target: "http://a"}]
    health_check: {enabled: true, path: health}`,
		"bad expected status": `backends: [{target: "http://a"}]
    health_check: {enabled: true, expected_status: [42]}`,
		"backend_tls on http backend": `backends: [{target: "http://a", backend_tls: {enabled: true}}]`,
		"negative drain timeout": `backends: [{target: "http://a"}]
    drain_timeout: -1s`,
	}
	for name, route := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, `
routes:
  - path_prefix: "/"
    `+route+`
`))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "routes[0]")
		})
	}
}
