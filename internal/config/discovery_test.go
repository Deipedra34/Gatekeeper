package config

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// discoveryRoute is a "/api" route with a discovery block, indented to
// match.
func discoveryRoute(block string) string {
	return `
routes:
  - path_prefix: "/api"
    discovery:
` + block
}

func TestDiscovery_LeftOutByDefault(t *testing.T) {
	cfg, err := loadYAML(t, minimalRoutes)
	require.NoError(t, err)
	rt := cfg.Routes[0]
	assert.Nil(t, rt.Discovery)
	assert.False(t, rt.DiscoveryEnabled())
	assert.Equal(t, "http://localhost:9000", rt.EffectiveBackends()[0].Target, "static backends are unchanged")

	out, err := yaml.Marshal(rt)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "discovery", "nothing shows up in a rendered route without it")
}

func TestDiscovery_Defaults(t *testing.T) {
	cfg, err := loadYAML(t, discoveryRoute(`
      type: dns
      dns:
        name: api.service.internal
        port: 8080
`))
	require.NoError(t, err)
	rt := cfg.Routes[0]
	d := rt.Discovery
	require.NotNil(t, d)
	assert.True(t, rt.DiscoveryEnabled())
	assert.Nil(t, rt.EffectiveBackends(), "no static backends: all come from discovery")
	assert.Equal(t, 30*time.Second, d.RefreshInterval.Duration)
	assert.Equal(t, 100, d.MaxInstances)
	assert.False(t, d.FallbackToStatic)
	assert.False(t, d.AllowEmpty)
	assert.Zero(t, d.SlowStart.Duration)
	assert.Empty(t, d.AllowedCIDRs)
	assert.Equal(t, DNSRecordA, d.DNS.RecordType)
	assert.Equal(t, 2*time.Second, d.DNS.Timeout.Duration)
	assert.Equal(t, 5*time.Second, d.DNS.MinTTL.Duration)
	assert.Equal(t, 5*time.Minute, d.DNS.MaxTTL.Duration)
	assert.Equal(t, 5*time.Minute, d.DNS.StaleTTL.Duration)
	assert.Equal(t, "http", d.EffectiveScheme(false))
	assert.Equal(t, "https", d.EffectiveScheme(true))
}

func TestDiscovery_TypeDefaults(t *testing.T) {
	cfg, err := loadYAML(t, `
routes:
  - path_prefix: "/file"
    discovery: {type: file, file: {path: /etc/gk/backends.yaml}}
  - path_prefix: "/consul"
    discovery: {type: consul, consul: {service: api}}
  - path_prefix: "/k8s"
    discovery: {type: kubernetes, kubernetes: {service: api}}
`)
	require.NoError(t, err)
	assert.Equal(t, 250*time.Millisecond, cfg.Routes[0].Discovery.File.Debounce.Duration)
	assert.Equal(t, "http://127.0.0.1:8500", cfg.Routes[1].Discovery.Consul.Address)
	assert.Equal(t, 5*time.Minute, cfg.Routes[1].Discovery.Consul.WaitTime.Duration)
	assert.Equal(t, "default", cfg.Routes[2].Discovery.Kubernetes.Namespace)
}

func TestDiscovery_FallbackKeepsStaticBackends(t *testing.T) {
	cfg, err := loadYAML(t, discoveryRoute(`
      type: file
      file: {path: /etc/gk/backends.json}
      fallback_to_static: true
    backends:
      - target: "http://10.0.0.1:9000"
`))
	require.NoError(t, err)
	rt := cfg.Routes[0]
	require.Len(t, rt.EffectiveBackends(), 1)
	assert.Equal(t, "http://10.0.0.1:9000", rt.EffectiveBackends()[0].Target)
}

func TestDiscovery_VariantsAndMirrors(t *testing.T) {
	cfg, err := loadYAML(t, `
routes:
  - path_prefix: "/api"
    traffic_split:
      variants:
        - name: stable
          weight: 90
          target: "http://10.0.0.1:9000"
        - name: canary
          weight: 10
          discovery: {type: dns, dns: {name: canary.internal, port: 9000}}
    mirror:
      enabled: true
      discovery: {type: dns, dns: {name: shadow.internal, port: 9000}}
`)
	require.NoError(t, err)
	rt := cfg.Routes[0]
	canary := rt.VariantRoute(1)
	require.NotNil(t, canary.Discovery)
	assert.Equal(t, "canary.internal", canary.Discovery.DNS.Name)
	assert.Equal(t, 30*time.Second, canary.Discovery.RefreshInterval.Duration, "variant sections get defaults too")
	assert.Nil(t, rt.VariantRoute(0).Discovery)
	require.NotNil(t, rt.Mirror.Discovery)
	assert.Equal(t, 100, rt.Mirror.Discovery.MaxInstances)
}

func TestDiscovery_RejectsBadSettings(t *testing.T) {
	cases := map[string]struct {
		yaml string
		want string
	}{
		"unknown type":   {`{type: eureka}`, "type must be dns, file, consul, or kubernetes"},
		"missing block":  {`{type: dns}`, "dns is required with type dns"},
		"foreign block":  {`{type: dns, dns: {name: a.b, port: 1}, file: {path: x.yaml}}`, "file does not apply to type dns"},
		"bad scheme":     {`{type: dns, dns: {name: a.b, port: 1}, scheme: ftp}`, "scheme must be http or https"},
		"short refresh":  {`{type: dns, dns: {name: a.b, port: 1}, refresh_interval: 100ms}`, "refresh_interval must be between 1s and 1h"},
		"negative slow":  {`{type: dns, dns: {name: a.b, port: 1}, slow_start: -1s}`, "slow_start must be between 0 and 1h"},
		"max instances":  {`{type: dns, dns: {name: a.b, port: 1}, max_instances: 20000}`, "max_instances must be between 1 and 10000"},
		"bad cidr":       {`{type: dns, dns: {name: a.b, port: 1}, allowed_cidrs: [10.0.0.0]}`, "is not a CIDR range"},
		"dns name":       {`{type: dns, dns: {name: "bad name", port: 1}}`, "is not a valid DNS name"},
		"dns no port":    {`{type: dns, dns: {name: a.b}}`, "port must be between 1 and 65535"},
		"srv port":       {`{type: dns, dns: {name: _http._tcp.a.b, record_type: SRV, port: 80}}`, "port does not apply to SRV"},
		"record type":    {`{type: dns, dns: {name: a.b, port: 1, record_type: MX}}`, "record_type must be A, AAAA, A_AAAA, or SRV"},
		"nameserver":     {`{type: dns, dns: {name: a.b, port: 1, nameservers: [dns.google]}}`, "must be an IP address"},
		"ttl bounds":     {`{type: dns, dns: {name: a.b, port: 1, min_ttl: 1m, max_ttl: 30s}}`, "max_ttl must be between min_ttl and 24h"},
		"min ttl":        {`{type: dns, dns: {name: a.b, port: 1, min_ttl: 500ms}}`, "min_ttl must be at least 1s"},
		"file ext":       {`{type: file, file: {path: /etc/backends.txt}}`, "must name a .yaml, .yml, or .json file"},
		"debounce":       {`{type: file, file: {path: b.yaml, debounce: 1m}}`, "debounce must be between 0 and 10s"},
		"consul address": {`{type: consul, consul: {address: "consul:8500", service: api}}`, "address must be an http:// or https:// URL"},
		"consul creds":   {`{type: consul, consul: {address: "http://u:p@consul:8500", service: api}}`, "no credentials"},
		"consul service": {`{type: consul, consul: {service: "a b"}}`, "service \"a b\" must be"},
		"consul tag":     {`{type: consul, consul: {service: api, tags: [""]}}`, "tags[0] must be a non-empty tag"},
		"token sources":  {`{type: consul, consul: {service: api, token_env: A, token_file: /b}}`, "set token_env or token_file, not both"},
		"wait time":      {`{type: consul, consul: {service: api, wait_time: 1h}}`, "wait_time must be between 1s and 10m"},
		"k8s service":    {`{type: kubernetes, kubernetes: {service: API}}`, "is not a valid Kubernetes Service name"},
		"k8s port name":  {`{type: kubernetes, kubernetes: {service: api, port_name: Web_Port}}`, "is not a valid port name"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadYAML(t, `
routes:
  - path_prefix: "/api"
    discovery: `+tc.yaml+"\n")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestDiscovery_RefusesAPlainTextConsulToken(t *testing.T) {
	_, err := loadYAML(t, discoveryRoute(`
      type: consul
      consul:
        service: api
        token: s3cr3t-acl-token
`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "never put the Consul ACL token in the config")
	assert.NotContains(t, err.Error(), "s3cr3t-acl-token", "the error never repeats the token")
}

func TestDiscovery_RejectsTargetWithDiscovery(t *testing.T) {
	_, err := loadYAML(t, discoveryRoute(`
      type: dns
      dns: {name: a.b, port: 1}
    target: "http://localhost:9000"
`))
	require.Error(t, err)
}

func TestDiscovery_SchemeMustBeHTTPSWithBackendTLS(t *testing.T) {
	_, err := loadYAML(t, discoveryRoute(`
      type: dns
      dns: {name: a.b, port: 443}
      scheme: http
    backend_tls: {enabled: true}
`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "scheme must be https when backend_tls is enabled")
}

func TestDiscovery_GRPCNeedsH2CForPlaintextBackends(t *testing.T) {
	_, err := loadYAML(t, `
routes:
  - path_prefix: "/echo.v1.Echo/"
    grpc: {enabled: true}
    discovery: {type: dns, dns: {name: echo.internal, port: 50051}}
`)
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "h2c"), err.Error())
}

func TestDiscovery_SplitRouteRefusesRouteLevelDiscovery(t *testing.T) {
	_, err := loadYAML(t, `
routes:
  - path_prefix: "/api"
    discovery: {type: dns, dns: {name: a.b, port: 1}}
    traffic_split:
      variants:
        - {name: a, weight: 50, target: "http://10.0.0.1:1"}
        - {name: b, weight: 50, target: "http://10.0.0.2:1"}
`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "discovery")
}
