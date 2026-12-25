package config

// Quota periods, the keys of a QuotaLimits map.
const (
	// QuotaHourly, QuotaDaily, and QuotaMonthly are calendar periods:
	// they start at the top of the hour, at midnight, and at midnight on
	// the 1st, in quotas.timezone, and every client's counter resets
	// together when one ends.
	QuotaHourly  = "hourly"
	QuotaDaily   = "daily"
	QuotaMonthly = "monthly"
	// QuotaRolling24h and QuotaRolling30d are rolling periods: the
	// requests of the last 24 hours, or the last 30 days, counted in
	// hourly or daily buckets.
	QuotaRolling24h = "rolling_24h"
	QuotaRolling30d = "rolling_30d"
)

// What a quota does when its store can't be reached, for
// QuotaConfig.OnStoreError.
const (
	QuotaFailOpen   = "fail_open"
	QuotaFailClosed = "fail_closed"
)

// QuotaConfig caps the total number of requests a client may make per
// hour, day, or month (or rolling 24 hours or 30 days), by client tier,
// across a set of routes or per group of routes. It's separate from
// rate limiting, which caps how fast a client may send: a quota caps how
// much it may send in all. Routes and tiers it doesn't name are left
// exactly as they were.
type QuotaConfig struct {
	// Enabled turns quotas on. Off (the default), the rest of the
	// section is still validated but nothing is counted or enforced.
	Enabled bool `yaml:"enabled"`

	// Timezone is the IANA time zone calendar periods follow, e.g.
	// "Europe/Istanbul". Defaults to UTC. Rolling periods don't depend
	// on it.
	Timezone string `yaml:"timezone"`

	// OnStoreError is what happens to a request whose quota can't be
	// checked because the store is unreachable: fail_open (the default)
	// lets it through and logs a warning, fail_closed answers 503. With
	// a Redis store, the in-memory fallback answers first while Redis is
	// down, so this only applies when that fails too.
	OnStoreError string `yaml:"on_store_error"`

	// CountFailedRequests makes requests a backend failed (5xx, or no
	// answer at all) count toward the quota. Off by default: a client
	// isn't charged for the gateway's or a backend's failures.
	CountFailedRequests bool `yaml:"count_failed_requests"`

	// CountCacheHits makes requests answered from the response cache
	// count. On by default: a cache hit is still a request served.
	CountCacheHits *bool `yaml:"count_cache_hits"`

	// Headers adds X-Quota-Limit, X-Quota-Remaining, and X-Quota-Reset
	// to every response on a route with a quota. On by default.
	Headers *bool `yaml:"headers"`

	// SoftLimits are usage percentages (e.g. 80, 95) past which a
	// response carries an X-Quota-Warning header, and crossing which
	// counts in gatekeeper_quota_soft_limit_warnings_total.
	SoftLimits []float64 `yaml:"soft_limits"`

	// Retention keeps a period's counters this long after it ends, so
	// the usage export can still report it. Defaults to 0: counters
	// expire shortly after their period does.
	Retention Duration `yaml:"retention"`

	// Routes are the routes, by label (path_prefix, or host), Tiers
	// covers: one counter per client across all of them. Left empty,
	// Tiers covers every route.
	Routes []string `yaml:"routes"`

	// Tiers are the limits of each client tier (the rate-limit tier a
	// client is in) across Routes. A tier left out has no quota there.
	Tiers map[string]QuotaLimits `yaml:"tiers"`

	// Groups are routes with quotas of their own, counted separately
	// from Tiers' (and on top of them, for routes in both).
	Groups []QuotaGroup `yaml:"groups"`

	// Costs say how much of a quota a request uses, when that's not 1:
	// the first rule that matches a request applies.
	Costs []QuotaCost `yaml:"costs"`

	// Overrides set a client's own limits in place of its tier's.
	Overrides []QuotaOverride `yaml:"overrides"`
}

// QuotaLimits are a tier's or a client's limits, by period: e.g.
// {monthly: 10000, daily: 1000}. A request is let through only if every
// period still has room for it.
type QuotaLimits map[string]int64

// QuotaGroup is a group of routes whose requests are counted together,
// apart from the account-wide quota.
type QuotaGroup struct {
	// Name identifies the group in counters, metrics, headers, and the
	// admin API: letters, digits, '-', and '_'.
	Name string `yaml:"name"`
	// Routes are the group's routes, by label. A route belongs to one
	// group at most.
	Routes []string `yaml:"routes"`
	// Tiers are the group's limits, by client tier.
	Tiers map[string]QuotaLimits `yaml:"tiers"`
}

// QuotaCost is how much of a quota the requests it matches use.
type QuotaCost struct {
	// Route is the route the rule is for, by label.
	Route string `yaml:"route"`
	// Methods restricts the rule to these HTTP methods. Empty, it
	// matches any.
	Methods []string `yaml:"methods"`
	// GRPCMethod restricts the rule to one gRPC method,
	// "package.Service/Method", or to a whole service,
	// "package.Service/*".
	GRPCMethod string `yaml:"grpc_method"`
	// WebSocket restricts the rule to WebSocket handshakes. A
	// connection costs its handshake's cost once; its messages are free.
	WebSocket bool `yaml:"websocket"`
	// Cost is what a matching request uses: 0 makes it free, and it's 1
	// for requests no rule matches.
	Cost int64 `yaml:"cost"`
}

// QuotaOverride gives one client its own limits. Exactly one of the
// identity fields names the client.
type QuotaOverride struct {
	// APIKey names the client by its API key. The key is fingerprinted
	// when the config loads and never appears in counters, metrics, or
	// the admin API.
	APIKey string `yaml:"api_key"`
	// JWTSubject names a JWT client by its client id claim (sub, unless
	// auth.jwt.client_id_claim says otherwise).
	JWTSubject string `yaml:"jwt_subject"`
	// CertCN names a client certificate by the identity auth.mtls takes
	// from it (its CN, by default).
	CertCN string `yaml:"cert_cn"`
	// IntrospectionIdentity names a client with an introspected token by
	// its identity_field.
	IntrospectionIdentity string `yaml:"introspection_identity"`
	// Client names the client the way the admin API and the usage
	// export do: "key:<fingerprint>", "jwt:<id>", "mtls:<id>",
	// "introspection:<id>", or an IP address.
	Client string `yaml:"client"`

	// Group, when set, makes the override apply to that group's limits
	// instead of the account-wide ones.
	Group string `yaml:"group"`

	// Limits replace the tier's for each period they name; periods they
	// leave out keep the tier's limit.
	Limits QuotaLimits `yaml:"limits"`
}

// DefaultQuotaTimezone is the time zone calendar periods follow when
// quotas.timezone is left out.
const DefaultQuotaTimezone = "UTC"

// applyDefaults fills in the settings left out. Booleans that default to
// true are pointers, so an explicit false survives.
func (q *QuotaConfig) applyDefaults() {
	if q.Timezone == "" {
		q.Timezone = DefaultQuotaTimezone
	}
	if q.OnStoreError == "" {
		q.OnStoreError = QuotaFailOpen
	}
	if q.CountCacheHits == nil {
		on := true
		q.CountCacheHits = &on
	}
	if q.Headers == nil {
		on := true
		q.Headers = &on
	}
}

// CountsCacheHits reports whether cache hits count toward quotas.
func (q QuotaConfig) CountsCacheHits() bool {
	return q.CountCacheHits == nil || *q.CountCacheHits
}

// HeadersEnabled reports whether responses carry the X-Quota-* headers.
func (q QuotaConfig) HeadersEnabled() bool { return q.Headers == nil || *q.Headers }
