package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	// Embedded, so quotas.timezone works where the system has no time
	// zone database: Windows, and scratch or distroless containers.
	_ "time/tzdata"
)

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

// Bounds on quota settings.
const (
	maxQuotaCost       = 1_000_000
	maxQuotaSoftLimits = 5
	maxQuotaRetention  = 400 * 24 * time.Hour
)

var quotaGroupName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// QuotaPeriods are every period a QuotaLimits map may name.
var QuotaPeriods = []string{QuotaHourly, QuotaDaily, QuotaMonthly, QuotaRolling24h, QuotaRolling30d}

// Location returns the time zone calendar periods follow.
func (q QuotaConfig) Location() (*time.Location, error) {
	tz := q.Timezone
	if tz == "" {
		tz = DefaultQuotaTimezone
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("quotas.timezone: unknown time zone %q", tz)
	}
	return loc, nil
}

// validateQuotas checks the quotas section against the routes and tiers
// it refers to.
func (c *Config) validateQuotas() error {
	q := c.Quotas
	if _, err := q.Location(); err != nil {
		return err
	}
	switch q.OnStoreError {
	case QuotaFailOpen, QuotaFailClosed:
	default:
		return fmt.Errorf("quotas.on_store_error must be %s or %s, got %q", QuotaFailOpen, QuotaFailClosed, q.OnStoreError)
	}
	if len(q.SoftLimits) > maxQuotaSoftLimits {
		return fmt.Errorf("quotas.soft_limits: at most %d thresholds", maxQuotaSoftLimits)
	}
	for i, p := range q.SoftLimits {
		if p <= 0 || p >= 100 {
			return fmt.Errorf("quotas.soft_limits[%d]: a percentage between 0 and 100, exclusive, got %v", i, p)
		}
		if i > 0 && p <= q.SoftLimits[i-1] {
			return fmt.Errorf("quotas.soft_limits must be in increasing order")
		}
	}
	if q.Retention.Duration < 0 || q.Retention.Duration > maxQuotaRetention {
		return fmt.Errorf("quotas.retention must be between 0 and %s", maxQuotaRetention)
	}

	routes := map[string]Route{}
	for _, rt := range c.Routes {
		routes[rt.Label()] = rt
	}
	checkRoute := func(where, label string) error {
		if _, ok := routes[label]; !ok {
			return fmt.Errorf("%s: no route %q (name routes by path_prefix, or host)", where, label)
		}
		return nil
	}

	if err := noDuplicates("quotas.routes", q.Routes); err != nil {
		return err
	}
	for i, label := range q.Routes {
		if err := checkRoute(fmt.Sprintf("quotas.routes[%d]", i), label); err != nil {
			return err
		}
	}
	if err := c.validateQuotaTiers("quotas.tiers", q.Tiers); err != nil {
		return err
	}

	groups := map[string]bool{}
	inGroup := map[string]string{}
	for i, g := range q.Groups {
		where := fmt.Sprintf("quotas.groups[%d]", i)
		if !quotaGroupName.MatchString(g.Name) {
			return fmt.Errorf("%s.name: 1 to 64 letters, digits, '-', or '_', got %q", where, g.Name)
		}
		if groups[g.Name] {
			return fmt.Errorf("%s.name: duplicate group %q", where, g.Name)
		}
		groups[g.Name] = true
		if len(g.Routes) == 0 {
			return fmt.Errorf("%s.routes: a group needs at least one route", where)
		}
		for j, label := range g.Routes {
			if err := checkRoute(fmt.Sprintf("%s.routes[%d]", where, j), label); err != nil {
				return err
			}
			if other, ok := inGroup[label]; ok {
				return fmt.Errorf("%s.routes[%d]: route %q is already in group %q; a route belongs to one group at most", where, j, label, other)
			}
			inGroup[label] = g.Name
		}
		if len(g.Tiers) == 0 {
			return fmt.Errorf("%s.tiers: a group needs limits for at least one tier", where)
		}
		if err := c.validateQuotaTiers(where+".tiers", g.Tiers); err != nil {
			return err
		}
	}

	covered := func(label string) bool {
		if _, ok := inGroup[label]; ok {
			return true
		}
		return len(q.Tiers) > 0 && (len(q.Routes) == 0 || slices.Contains(q.Routes, label))
	}
	for i, rule := range q.Costs {
		if err := validateQuotaCost(fmt.Sprintf("quotas.costs[%d]", i), rule, routes, covered); err != nil {
			return err
		}
	}

	seen := map[string]bool{}
	for i, o := range q.Overrides {
		where := fmt.Sprintf("quotas.overrides[%d]", i)
		id, err := o.identity(where)
		if err != nil {
			return err
		}
		if o.Group != "" && !groups[o.Group] {
			return fmt.Errorf("%s.group: no quota group %q", where, o.Group)
		}
		if o.Group == "" && len(q.Tiers) == 0 {
			return fmt.Errorf("%s: without quotas.tiers there's no account-wide quota to override; set group", where)
		}
		if len(o.Limits) == 0 {
			return fmt.Errorf("%s.limits: set at least one period's limit", where)
		}
		if err := validateQuotaLimits(where+".limits", o.Limits); err != nil {
			return err
		}
		if seen[id+"\x00"+o.Group] {
			return fmt.Errorf("%s: a second override for the same client and group", where)
		}
		seen[id+"\x00"+o.Group] = true
	}

	if q.Enabled && len(q.Tiers) == 0 && len(q.Groups) == 0 {
		return fmt.Errorf("quotas.enabled is true but neither quotas.tiers nor quotas.groups sets a limit")
	}
	return nil
}

// validateQuotaTiers checks a tiers map: every tier is a rate_limit tier
// and its limits are valid.
func (c *Config) validateQuotaTiers(where string, tiers map[string]QuotaLimits) error {
	for name, limits := range tiers {
		if _, ok := c.RateLimit.Tiers[name]; !ok {
			return fmt.Errorf("%s: no rate_limit tier %q; a quota tier is a rate-limit tier", where, name)
		}
		if len(limits) == 0 {
			return fmt.Errorf("%s.%s: set at least one period's limit, or leave the tier out", where, name)
		}
		if err := validateQuotaLimits(where+"."+name, limits); err != nil {
			return err
		}
	}
	return nil
}

func validateQuotaLimits(where string, limits QuotaLimits) error {
	for period, n := range limits {
		if !slices.Contains(QuotaPeriods, period) {
			return fmt.Errorf("%s: unknown period %q; use %s", where, period, strings.Join(QuotaPeriods, ", "))
		}
		if n < 0 {
			return fmt.Errorf("%s.%s: a limit can't be negative", where, period)
		}
	}
	return nil
}

func validateQuotaCost(where string, rule QuotaCost, routes map[string]Route, covered func(string) bool) error {
	rt, ok := routes[rule.Route]
	if !ok {
		return fmt.Errorf("%s.route: no route %q", where, rule.Route)
	}
	if !covered(rule.Route) {
		return fmt.Errorf("%s.route: route %q has no quota, so a cost there would never apply", where, rule.Route)
	}
	if rule.Cost < 0 || rule.Cost > maxQuotaCost {
		return fmt.Errorf("%s.cost must be between 0 and %d", where, maxQuotaCost)
	}
	for j, m := range rule.Methods {
		if m == "" || strings.ToUpper(m) != m || strings.ContainsAny(m, " \t/") {
			return fmt.Errorf("%s.methods[%d]: an upper-case HTTP method, got %q", where, j, m)
		}
	}
	if rule.GRPCMethod != "" {
		if !rt.GRPCEnabled() {
			return fmt.Errorf("%s.grpc_method: route %q has no grpc section", where, rule.Route)
		}
		svc, method, ok := strings.Cut(strings.TrimPrefix(rule.GRPCMethod, "/"), "/")
		if !ok || svc == "" || method == "" || strings.Contains(method, "/") {
			return fmt.Errorf("%s.grpc_method: \"package.Service/Method\" or \"package.Service/*\", got %q", where, rule.GRPCMethod)
		}
		if len(rule.Methods) > 0 || rule.WebSocket {
			return fmt.Errorf("%s: grpc_method can't be combined with methods or websocket", where)
		}
	}
	if rule.WebSocket && !rt.WebSocketEnabled() {
		return fmt.Errorf("%s.websocket: route %q doesn't accept WebSocket connections", where, rule.Route)
	}
	return nil
}

// identity returns the client the override names, in the form Client
// takes, and checks exactly one identity field is set. An API key comes
// back as itself; the quota engine fingerprints it.
func (o QuotaOverride) identity(where string) (string, error) {
	var id string
	n := 0
	for _, f := range []struct{ prefix, value string }{
		{"apikey:", o.APIKey}, {"jwt:", o.JWTSubject}, {"mtls:", o.CertCN},
		{"introspection:", o.IntrospectionIdentity}, {"", o.Client},
	} {
		if f.value != "" {
			n++
			id = f.prefix + f.value
		}
	}
	if n != 1 {
		return "", fmt.Errorf("%s: set exactly one of api_key, jwt_subject, cert_cn, introspection_identity, client", where)
	}
	if o.Client != "" && !ValidQuotaClient(o.Client) {
		return "", fmt.Errorf("%s.client: \"key:<fingerprint>\", \"jwt:<id>\", \"mtls:<id>\", \"introspection:<id>\", or an IP address, got %q", where, o.Client)
	}
	return id, nil
}

// ValidQuotaClient reports whether s names a client the way quotas do:
// "key:<12 hex>" for an API key, "owner:<owner>" for managed ones,
// "jwt:<id>", "mtls:<id>", or
// "introspection:<id>" for an authenticated identity, or an IP address.
func ValidQuotaClient(s string) bool {
	if fp, ok := strings.CutPrefix(s, "key:"); ok {
		if len(fp) != 12 {
			return false
		}
		for _, r := range fp {
			if !strings.ContainsRune("0123456789abcdef", r) {
				return false
			}
		}
		return true
	}
	for _, p := range []string{"owner:", "jwt:", "mtls:", "introspection:"} {
		if rest, ok := strings.CutPrefix(s, p); ok {
			return rest != ""
		}
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

func noDuplicates(where string, values []string) error {
	seen := map[string]bool{}
	for _, v := range values {
		if seen[v] {
			return fmt.Errorf("%s: %q appears twice", where, v)
		}
		seen[v] = true
	}
	return nil
}
