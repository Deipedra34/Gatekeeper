package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const quotaBase = `
rate_limit:
  tiers:
    free: {requests_per_second: 10, burst: 10}
    premium: {requests_per_second: 100, burst: 100}
routes:
  - path_prefix: /api
    target: http://127.0.0.1:9001
  - path_prefix: /reports
    target: http://127.0.0.1:9002
`

func TestQuotaConfig_DefaultsAndOff(t *testing.T) {
	cfg, err := loadYAML(t, quotaBase)
	require.NoError(t, err)
	q := cfg.Quotas
	assert.False(t, q.Enabled)
	assert.Equal(t, "UTC", q.Timezone)
	assert.Equal(t, QuotaFailOpen, q.OnStoreError)
	assert.True(t, q.CountsCacheHits())
	assert.True(t, q.HeadersEnabled())
	assert.False(t, q.CountFailedRequests)
}

func TestQuotaConfig_Valid(t *testing.T) {
	cfg, err := loadYAML(t, quotaBase+`
quotas:
  enabled: true
  timezone: Europe/Istanbul
  on_store_error: fail_closed
  count_cache_hits: false
  soft_limits: [80, 95]
  routes: ["/api"]
  tiers:
    free: {monthly: 1000, daily: 100}
  groups:
    - name: reports
      routes: ["/reports"]
      tiers: {premium: {rolling_30d: 5}}
  costs:
    - {route: /api, methods: [POST], cost: 5}
  overrides:
    - {api_key: secret-key, limits: {monthly: 5000}}
    - {client: "jwt:alice", group: reports, limits: {rolling_30d: 50}}
`)
	require.NoError(t, err)
	loc, err := cfg.Quotas.Location()
	require.NoError(t, err)
	assert.Equal(t, "Europe/Istanbul", loc.String())
	assert.False(t, cfg.Quotas.CountsCacheHits())
}

func TestQuotaConfig_Invalid(t *testing.T) {
	cases := map[string]struct{ yaml, want string }{
		"timezone":       {"timezone: Mars/Olympus\n  tiers: {free: {daily: 1}}", "unknown time zone"},
		"store mode":     {"on_store_error: maybe\n  tiers: {free: {daily: 1}}", "on_store_error"},
		"soft order":     {"soft_limits: [95, 80]\n  tiers: {free: {daily: 1}}", "increasing"},
		"soft range":     {"soft_limits: [100]\n  tiers: {free: {daily: 1}}", "between 0 and 100"},
		"unknown period": {"tiers: {free: {weekly: 1}}", "unknown period"},
		"negative":       {"tiers: {free: {daily: -1}}", "negative"},
		"unknown tier":   {"tiers: {gold: {daily: 1}}", "no rate_limit tier"},
		"unknown route":  {"routes: [/nope]\n  tiers: {free: {daily: 1}}", "no route"},
		"empty":          {"timezone: UTC", "neither quotas.tiers nor quotas.groups"},
		"group name":     {"groups: [{name: 'a b', routes: [/api], tiers: {free: {daily: 1}}}]", "letters, digits"},
		"group twice":    {"groups: [{name: a, routes: [/api], tiers: {free: {daily: 1}}}, {name: b, routes: [/api], tiers: {free: {daily: 1}}}]", "already in group"},
		"cost no quota":  {"routes: [/api]\n  tiers: {free: {daily: 1}}\n  costs: [{route: /reports, cost: 2}]", "has no quota"},
		"cost negative":  {"tiers: {free: {daily: 1}}\n  costs: [{route: /api, cost: -1}]", "cost must be"},
		"cost grpc":      {"tiers: {free: {daily: 1}}\n  costs: [{route: /api, grpc_method: a.B/C, cost: 2}]", "no grpc section"},
		"override none":  {"tiers: {free: {daily: 1}}\n  overrides: [{limits: {daily: 2}}]", "exactly one"},
		"override two":   {"tiers: {free: {daily: 1}}\n  overrides: [{api_key: k, client: 'jwt:a', limits: {daily: 2}}]", "exactly one"},
		"override bad":   {"tiers: {free: {daily: 1}}\n  overrides: [{client: 'bob', limits: {daily: 2}}]", "client"},
		"override group": {"tiers: {free: {daily: 1}}\n  overrides: [{client: 'jwt:a', group: x, limits: {daily: 2}}]", "no quota group"},
		"override dup":   {"tiers: {free: {daily: 1}}\n  overrides: [{client: 'jwt:a', limits: {daily: 2}}, {jwt_subject: a, limits: {daily: 3}}]", "second override"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadYAML(t, quotaBase+"quotas:\n  enabled: true\n  "+tc.yaml+"\n")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestValidQuotaClient(t *testing.T) {
	for _, ok := range []string{"key:0123456789ab", "jwt:a", "mtls:cn", "introspection:x", "10.0.0.1", "::1"} {
		assert.True(t, ValidQuotaClient(ok), ok)
	}
	for _, bad := range []string{"key:short", "key:0123456789AB", "jwt:", "secret-key", strings.Repeat("x", 5)} {
		assert.False(t, ValidQuotaClient(bad), bad)
	}
}
