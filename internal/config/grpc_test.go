package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// grpcRouteYAML is a config with one gRPC route; grpcExtra goes under its
// grpc section and routeExtra under the route itself.
func grpcRouteYAML(target, grpcExtra, routeExtra string) string {
	return `
routes:
  - target: "` + target + `"
    grpc:
      enabled: true
      match:
        - service: echo.v1.Echo
` + grpcExtra + "\n" + routeExtra + `
  - path_prefix: "/"
    target: "http://localhost:9000"
`
}

func TestGRPCConfig_RoutesWithoutGRPCAreUnchanged(t *testing.T) {
	cfg, err := loadYAML(t, minimalRoutes)
	require.NoError(t, err)
	for _, r := range cfg.Routes {
		assert.False(t, r.GRPCEnabled())
		assert.Nil(t, r.GRPC)
	}
}

func TestGRPCConfig_DisabledSectionIsIgnored(t *testing.T) {
	cfg, err := loadYAML(t, `
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
    grpc:
      enabled: false
`)
	require.NoError(t, err)
	assert.False(t, cfg.Routes[0].GRPCEnabled())
	assert.Equal(t, "/", cfg.Routes[0].Label())
}

func TestGRPCConfig_Defaults(t *testing.T) {
	cfg, err := loadYAML(t, grpcRouteYAML("https://grpc.internal:8443", "", ""))
	require.NoError(t, err)
	r := cfg.Routes[0]
	require.True(t, r.GRPCEnabled())
	g := r.GRPC
	assert.False(t, g.BackendH2C, "h2c to backends only when asked for")
	assert.False(t, g.AllowReflection, "reflection is blocked by default")
	assert.Equal(t, 4<<20, g.MaxMessageBytes)
	assert.Equal(t, 5*time.Minute, g.StreamIdleTimeout.Duration)
	assert.Equal(t, time.Hour, g.MaxStreamDuration.Duration)
	assert.Zero(t, g.Timeout.Duration)
	assert.Zero(t, g.MaxConcurrentStreams)
	assert.Zero(t, g.MaxConcurrentStreamsPerClient)
	assert.Nil(t, g.StreamMessageRate)
	assert.Equal(t, "grpc:echo.v1.Echo", r.Label(), "a route matched by service alone is named after its rules")
}

func TestGRPCConfig_FullSection(t *testing.T) {
	cfg, err := loadYAML(t, grpcRouteYAML("http://localhost:50051", `
        - method: /billing.v1.Billing/GetInvoice
        - prefix: /inventory.v1.
      backend_h2c: true
      max_message_bytes: 1024
      timeout: 3s
      max_stream_duration: 10m
      stream_idle_timeout: 30s
      max_concurrent_streams: 100
      max_concurrent_streams_per_client: 5
      stream_message_rate: {messages_per_second: 10, burst: 20}
      allow_reflection: true
      methods:
        - method: /echo.v1.Echo/Say
          timeout: 1s
          rate_limit: {requests_per_second: 2, burst: 4}
          retry_on_unavailable: true
        - service: echo.v1.Echo
          max_message_bytes: 512
          stream_message_rate: {messages_per_second: 1, burst: 1}`, `
    health_check:
      enabled: true
      type: grpc
      grpc_service: echo.v1.Echo`))
	require.NoError(t, err)
	r := cfg.Routes[0]
	g := r.GRPC
	assert.Equal(t, "grpc:echo.v1.Echo,/billing.v1.Billing/GetInvoice,/inventory.v1.*", r.Label())
	assert.True(t, g.BackendH2C)
	assert.Equal(t, 1024, g.MaxMessageBytes)
	assert.Equal(t, 3*time.Second, g.Timeout.Duration)
	assert.Equal(t, 10*time.Minute, g.MaxStreamDuration.Duration)
	assert.Equal(t, 30*time.Second, g.StreamIdleTimeout.Duration)
	assert.Equal(t, 100, g.MaxConcurrentStreams)
	assert.Equal(t, 5, g.MaxConcurrentStreamsPerClient)
	assert.Equal(t, MessageRate{MessagesPerSecond: 10, Burst: 20}, *g.StreamMessageRate)
	assert.True(t, g.AllowReflection)
	require.Len(t, g.Methods, 2)
	assert.Equal(t, "/echo.v1.Echo/Say", g.Methods[0].Selector())
	assert.True(t, g.Methods[0].RetryOnUnavailable)
	assert.Equal(t, 2.0, g.Methods[0].RateLimit.RequestsPerSecond)
	assert.Equal(t, "echo.v1.Echo", g.Methods[1].Selector())
	assert.Equal(t, 512, g.Methods[1].MaxMessageBytes)
	assert.Equal(t, HealthCheckGRPC, r.HealthCheck.Type)
	assert.Equal(t, "echo.v1.Echo", r.HealthCheck.GRPCService)
}

func TestGRPCConfig_PathPrefixStillWorks(t *testing.T) {
	cfg, err := loadYAML(t, `
routes:
  - path_prefix: "/echo.v1.Echo/"
    target: "https://grpc.internal"
    grpc:
      enabled: true
`)
	require.NoError(t, err)
	assert.Equal(t, "/echo.v1.Echo/", cfg.Routes[0].Label())
}

func TestGRPCConfig_Validation(t *testing.T) {
	cases := []struct {
		name, yaml, wantErr string
	}{
		{"plain http target without backend_h2c",
			grpcRouteYAML("http://localhost:50051", "", ""), "set grpc.backend_h2c: true"},
		{"neither path_prefix, host, nor match", `
routes:
  - target: "https://grpc.internal"
    grpc:
      enabled: true
`, "either path_prefix or host must be set (or, on a gRPC route, grpc.match)"},
		{"match rule with two selectors", grpcRouteYAML("https://g", `
        - service: a.B
          method: /a.B/C`, ""), "set exactly one of service, method, and prefix"},
		{"method that is not a full path", grpcRouteYAML("https://g", `
        - method: echo.v1.Echo/Say`, ""), "must be a full method path"},
		{"service with a slash", grpcRouteYAML("https://g", `
        - service: echo.v1.Echo/Say`, ""), "must be a fully qualified service name"},
		{"prefix without a leading slash", grpcRouteYAML("https://g", `
        - prefix: echo.`, ""), "must start with /"},
		{"catch-all prefix", grpcRouteYAML("https://g", `
        - prefix: /`, ""), "must start with /"},
		{"duplicate match rule", grpcRouteYAML("https://g", `
        - service: echo.v1.Echo`, ""), "listed twice"},
		{"negative max_message_bytes", grpcRouteYAML("https://g", `
      max_message_bytes: -1`, ""), "grpc.max_message_bytes"},
		{"oversized max_message_bytes", grpcRouteYAML("https://g", `
      max_message_bytes: 2147483647`, ""), "grpc.max_message_bytes"},
		{"negative stream_idle_timeout", grpcRouteYAML("https://g", `
      stream_idle_timeout: -1s`, ""), "must be >= 0"},
		{"negative stream cap", grpcRouteYAML("https://g", `
      max_concurrent_streams_per_client: -1`, ""), "must be >= 0"},
		{"empty stream_message_rate", grpcRouteYAML("https://g", `
      stream_message_rate: {messages_per_second: 0, burst: 1}`, ""), "grpc.stream_message_rate.messages_per_second and burst must be > 0"},
		{"method entry with both service and method", grpcRouteYAML("https://g", `
      methods:
        - service: echo.v1.Echo
          method: /echo.v1.Echo/Say`, ""), "set exactly one of service and method"},
		{"method entry listed twice", grpcRouteYAML("https://g", `
      methods:
        - method: /echo.v1.Echo/Say
        - method: /echo.v1.Echo/Say`, ""), "listed twice"},
		{"method rate limit without a rate", grpcRouteYAML("https://g", `
      methods:
        - method: /echo.v1.Echo/Say
          rate_limit: {requests_per_second: 0, burst: 1}`, ""), "rate_limit.requests_per_second and burst must be > 0"},
		{"OpenAPI validation on a gRPC route", grpcRouteYAML("https://g", "", `
    validation:
      enabled: true
      openapi_file: spec.yaml`), "validation does not apply to gRPC routes"},
		{"transforms on a gRPC route", grpcRouteYAML("https://g", "", `
    transform:
      request:
        add_headers: {X-A: b}`), "transform does not apply to gRPC routes"},
		{"grpc health check without grpc", `
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
    health_check:
      enabled: true
      type: grpc
`, "health_check.type grpc needs grpc.enabled: true"},
		{"unknown health check type", grpcRouteYAML("https://g", "", `
    health_check:
      enabled: true
      type: tcp`), "health_check.type must be http or grpc"},
		{"grpc_service on an http health check", `
routes:
  - path_prefix: "/"
    target: "http://localhost:9000"
    health_check:
      enabled: true
      grpc_service: echo.v1.Echo
`, "health_check.grpc_service only applies to health_check.type grpc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadYAML(t, tc.yaml)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// A split gRPC route checks every variant's targets.
func TestGRPCConfig_SplitVariantsNeedH2CForPlainHTTP(t *testing.T) {
	_, err := loadYAML(t, `
routes:
  - path_prefix: "/"
    grpc:
      enabled: true
    traffic_split:
      variants:
        - name: stable
          weight: 90
          target: "https://stable.internal"
        - name: canary
          weight: 10
          target: "http://canary.internal:50051"
`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "http://canary.internal:50051")
}
