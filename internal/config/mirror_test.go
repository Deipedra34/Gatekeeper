package config

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// mirrorRoute is a "/api" route with a mirror block, indented to match.
func mirrorRoute(block string) string {
	return `
routes:
  - path_prefix: "/api"
    target: "http://localhost:9000"
    mirror:
` + block
}

func TestMirror_LeftOutByDefault(t *testing.T) {
	cfg, err := loadYAML(t, minimalRoutes)
	require.NoError(t, err)
	rt := cfg.Routes[0]
	assert.Nil(t, rt.Mirror, "a route without the section has none")
	assert.False(t, rt.MirrorEnabled())

	out, err := yaml.Marshal(rt)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "mirror", "nothing shows up in a rendered route without it")
}

func TestMirror_Defaults(t *testing.T) {
	cfg, err := loadYAML(t, mirrorRoute(`
      enabled: true
      backends:
        - target: "http://shadow:9000"
`))
	require.NoError(t, err)
	rt := cfg.Routes[0]
	m := rt.Mirror
	require.NotNil(t, m)
	assert.True(t, rt.MirrorEnabled())
	assert.Equal(t, 100.0, m.EffectiveSamplePercent())
	assert.Equal(t, []string{"GET", "HEAD", "OPTIONS"}, m.Methods)
	assert.False(t, m.AllowUnsafeMethods)
	assert.Equal(t, 4, m.MaxConcurrent)
	assert.Equal(t, 64, m.QueueSize)
	assert.Equal(t, 5*time.Second, m.Timeout.Duration)
	assert.EqualValues(t, 1<<20, m.MaxBodyBytes)
	assert.False(t, m.ForwardCredentials)
	assert.Empty(t, m.HostOverride)
	assert.Equal(t, LBRoundRobin, m.LBStrategy)
	assert.True(t, m.CircuitBreaker.IsEnabled())
	assert.Equal(t, 5, m.CircuitBreaker.FailureThreshold)
	assert.Equal(t, 30*time.Second, m.CircuitBreaker.OpenDuration.Duration)
	assert.False(t, m.CompareEnabled())
	assert.False(t, m.AutoDisableEnabled())

	backends := m.EffectiveBackends()
	require.Len(t, backends, 1)
	assert.Equal(t, 1, backends[0].Weight)
	require.NotNil(t, backends[0].BackendTLS)
}

func TestMirror_DisabledSectionStaysOff(t *testing.T) {
	cfg, err := loadYAML(t, mirrorRoute(`
      enabled: false
`))
	require.NoError(t, err, "a disabled section needs no backends")
	assert.False(t, cfg.Routes[0].MirrorEnabled())
}

func TestMirror_SafeMethodsByDefault(t *testing.T) {
	m := RouteMirror{}
	for _, method := range []string{"GET", "HEAD", "OPTIONS"} {
		assert.True(t, m.MirrorsMethod(method), method)
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "CONNECT", "get"} {
		assert.False(t, m.MirrorsMethod(method), method)
	}
	assert.Empty(t, m.UnsafeMethods())
}

func TestMirror_UnsafeMethodsNeedTheExplicitFlag(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "PURGE"} {
		_, err := loadYAML(t, mirrorRoute(`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      methods: [GET, `+method+`]
`))
		require.Error(t, err, method)
		assert.Contains(t, err.Error(), "allow_unsafe_methods", method)
		assert.Contains(t, err.Error(), method)

		cfg, err := loadYAML(t, mirrorRoute(`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      methods: [GET, `+method+`]
      allow_unsafe_methods: true
`))
		require.NoError(t, err, method)
		m := cfg.Routes[0].Mirror
		assert.True(t, m.MirrorsMethod(method))
		assert.Equal(t, []string{method}, m.UnsafeMethods())
	}

	_, err := loadYAML(t, mirrorRoute(`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      methods: [TRACE, HEAD]
`))
	assert.NoError(t, err, "TRACE is safe")
}

func TestMirror_SamplePercent(t *testing.T) {
	for _, p := range []string{"0", "10", "33.3", "100"} {
		_, err := loadYAML(t, mirrorRoute(`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      sample_percent: `+p+`
`))
		assert.NoError(t, err, p)
	}
	cfg, err := loadYAML(t, mirrorRoute(`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      sample_percent: 0
`))
	require.NoError(t, err)
	assert.Equal(t, 0.0, cfg.Routes[0].Mirror.EffectiveSamplePercent(), "an explicit 0 stays 0")
}

func TestMirror_CompareAndAutoDisableDefaults(t *testing.T) {
	cfg, err := loadYAML(t, mirrorRoute(`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      compare:
        enabled: true
      auto_disable:
        enabled: true
`))
	require.NoError(t, err)
	m := cfg.Routes[0].Mirror
	require.True(t, m.CompareEnabled())
	c := m.Compare
	assert.True(t, c.CompareStatus())
	assert.Equal(t, MirrorCompareBodyExact, c.EffectiveBody())
	assert.EqualValues(t, 64<<10, c.MaxBodyBytes)
	assert.Equal(t, 50, c.DiffBufferSize)
	assert.True(t, c.ShouldLogMismatches())
	assert.Zero(t, c.LatencyThreshold.Duration)

	require.True(t, m.AutoDisableEnabled())
	a := m.AutoDisable
	assert.Equal(t, 50.0, a.ErrorRatePercent)
	assert.Equal(t, 50.0, a.DropRatePercent)
	assert.Equal(t, 20, a.MinRequests)
	assert.Equal(t, time.Minute, a.Window.Duration)
	assert.Equal(t, 5*time.Minute, a.Cooldown.Duration)
}

func TestMirror_SplitVariants(t *testing.T) {
	split := `
routes:
  - path_prefix: "/api"
    traffic_split:
      variants:
        - {name: stable, target: "http://stable:9000", weight: 90}
        - {name: canary, target: "http://canary:9000", weight: 10}
    mirror:
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      variants: [%s]
`
	_, err := loadYAML(t, fmt.Sprintf(split, "canary"))
	assert.NoError(t, err)
	_, err = loadYAML(t, fmt.Sprintf(split, "nope"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `no variant "nope"`)

	_, err = loadYAML(t, mirrorRoute(`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      variants: [canary]
`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "only applies to a route with a traffic_split")
}

func TestMirror_Invalid(t *testing.T) {
	cases := map[string]struct{ block, want string }{
		"no backends": {`
      enabled: true
`, "at least one shadow backend"},
		"bad target": {`
      enabled: true
      backends: [{target: "shadow:9000"}]
`, "must be an http:// or https:// URL"},
		"duplicate target": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}, {target: "http://shadow:9000"}]
`, "listed twice"},
		"primary as shadow": {`
      enabled: true
      backends: [{target: "http://localhost:9000/"}]
`, "one of the route's own backends"},
		"negative weight": {`
      enabled: true
      backends: [{target: "http://shadow:9000", weight: -1}]
`, "weight must be >= 0"},
		"lb strategy": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      lb_strategy: consistent_hash
`, "lb_strategy"},
		"sample over 100": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      sample_percent: 101
`, "sample_percent"},
		"negative sample": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      sample_percent: -1
`, "sample_percent"},
		"lower-case method": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      methods: [get]
`, "upper-case HTTP method"},
		"connect": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      methods: [CONNECT]
      allow_unsafe_methods: true
`, "CONNECT is never mirrored"},
		"duplicate method": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      methods: [GET, GET]
`, "listed twice"},
		"max_concurrent": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      max_concurrent: 5000
`, "max_concurrent"},
		"queue_size": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      queue_size: -3
`, "queue_size"},
		"timeout": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      timeout: 1h
`, "timeout"},
		"max_body_bytes": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      max_body_bytes: -1
`, "max_body_bytes"},
		"exclude_headers": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      exclude_headers: ["bad header"]
`, "exclude_headers[0]"},
		"host_override with scheme": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      host_override: "http://shadow.internal"
`, "host_override"},
		"compare body": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      compare: {enabled: true, body: fuzzy}
`, "compare.body"},
		"ignore_fields without json": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      compare: {enabled: true, body: exact, ignore_fields: [id]}
`, "ignore_fields only applies to body: json"},
		"ignore_fields path": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      compare: {enabled: true, body: json, ignore_fields: ["data..id"]}
`, "ignore_fields[0]"},
		"compare header": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      compare: {enabled: true, headers: ["Content Type"]}
`, "compare.headers[0]"},
		"compare body cap": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      compare: {enabled: true, max_body_bytes: 99999999}
`, "compare.max_body_bytes"},
		"diff buffer": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      compare: {enabled: true, diff_buffer_size: 5000}
`, "diff_buffer_size"},
		"auto_disable rate": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      auto_disable: {enabled: true, error_rate_percent: 150}
`, "error_rate_percent"},
		"auto_disable drop rate": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      auto_disable: {enabled: true, drop_rate_percent: -5}
`, "drop_rate_percent"},
		"breaker": {`
      enabled: true
      backends: [{target: "http://shadow:9000"}]
      circuit_breaker: {failure_threshold: -1}
`, "circuit_breaker"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadYAML(t, mirrorRoute(tc.block))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.Contains(t, err.Error(), "routes[0].mirror")
		})
	}
}

func TestMirror_NotOnGRPCRoutes(t *testing.T) {
	_, err := loadYAML(t, `
routes:
  - path_prefix: "/echo.v1.Echo/"
    target: "http://localhost:50051"
    grpc:
      enabled: true
      backend_h2c: true
    mirror:
      enabled: true
      backends: [{target: "http://shadow:50051"}]
`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "routes[0].mirror does not apply to gRPC routes")
}
