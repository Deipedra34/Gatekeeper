// Package metrics exposes Gatekeeper's Prometheus-compatible admin
// endpoint: counts of allowed/rejected requests per client and tier,
// the rate limiter's current remaining allowance per client, request
// latency, authentication successes/failures by method, WebSocket
// connection activity per route, TLS handshake/certificate state, and
// traffic split variants' requests, errors, latency, and weights, and
// OpenAPI request validation results, and request mirroring.
package metrics

import (
	"net/http"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds every collector Gatekeeper reports, plus the private
// registry they're registered against. Keeping our own registry instead
// of using Prometheus's global default one means the process's metrics
// stay self-contained — which matters once tests start spinning up more
// than one instance in the same process.
type Metrics struct {
	registry *prometheus.Registry

	RequestsAllowed  *prometheus.CounterVec
	RequestsRejected *prometheus.CounterVec
	LimiterRemaining *prometheus.GaugeVec
	RequestDuration  *prometheus.HistogramVec

	// ProxyRetries counts retry attempts made against backend services,
	// by route. It does not include each request's initial attempt, so
	// it stays independent of RequestsAllowed and a retried request is
	// never double-counted against a client's rate limit.
	ProxyRetries *prometheus.CounterVec

	// ProxyOutcomes counts the final outcome of each proxied request —
	// "success" or "failure" — after any retries, by route. It's
	// incremented exactly once per incoming request regardless of how
	// many backend attempts it took.
	ProxyOutcomes *prometheus.CounterVec

	// CacheHits and CacheMisses count GET requests served from the
	// response cache versus forwarded to the backend, by route. Neither
	// is incremented for a route with caching disabled, a non-GET
	// request, or a request carrying the cache-bypass header.
	CacheHits   *prometheus.CounterVec
	CacheMisses *prometheus.CounterVec

	// CircuitBreakerState reports each route's current circuit breaker
	// state as a number: 0 (closed), 1 (open), 2 (half-open) — see
	// circuitbreaker.State. A route with circuit breaking disabled never
	// gets a series here.
	CircuitBreakerState *prometheus.GaugeVec

	// CircuitBreakerRejections counts requests that were failed fast
	// because a route's circuit breaker was open (or its Half-Open trial
	// slots were full), by route. These never reach the backend and are
	// not reflected in ProxyOutcomes.
	CircuitBreakerRejections *prometheus.CounterVec

	// AuthRequests counts authentication decisions by method ("api_key"
	// or "jwt") and result ("success" or "failure"). Each request that
	// reaches the auth middleware with auth enabled is counted exactly
	// once. A rejected request is attributed to "jwt" if it carried a
	// bearer token and to "api_key" otherwise, except on a jwt-only route,
	// where it's always "jwt".
	AuthRequests *prometheus.CounterVec

	// WebSocketActive is the number of currently open proxied WebSocket
	// connections, by route.
	WebSocketActive *prometheus.GaugeVec

	// WebSocketOpened and WebSocketClosed count proxied WebSocket
	// connections that completed the upgrade handshake, and those that
	// have since closed, by route. WebSocketClosed is further split by
	// reason: "client" or "backend" (that side closed or disconnected),
	// "idle_timeout", or "shutdown".
	WebSocketOpened *prometheus.CounterVec
	WebSocketClosed *prometheus.CounterVec

	// WebSocketRejections counts upgrade requests refused before a
	// connection was established, by route and reason: "auth",
	// "rate_limit", "origin", "max_connections", "disabled",
	// "circuit_open", "shutting_down", or "backend" (the backend was
	// unreachable or answered something other than 101).
	WebSocketRejections *prometheus.CounterVec

	// WebSocketDuration is how long each proxied WebSocket connection
	// stayed open, from the 101 response to teardown, by route.
	WebSocketDuration *prometheus.HistogramVec

	// TLSHandshakes counts completed TLS handshakes on the gateway's
	// listener, by negotiated protocol version ("TLS 1.2", "TLS 1.3").
	TLSHandshakes *prometheus.CounterVec

	// TLSHandshakeErrors counts failed TLS handshakes, by reason:
	// "protocol_version", "cipher_suite", "client_certificate", or "other".
	TLSHandshakeErrors *prometheus.CounterVec

	// MTLSVerifications counts client certificate verification outcomes
	// during the handshake, by result ("success" or "failure") and reason
	// ("verified" on success; "no_certificate", "unknown_authority",
	// "expired", or "invalid" on failure).
	MTLSVerifications *prometheus.CounterVec

	// TLSCertificateReloads counts attempts to (re)load the server
	// certificate, by result ("success" or "failure").
	TLSCertificateReloads *prometheus.CounterVec

	certExpiry *certExpiryCollector

	// BackendRequests counts backend attempts per backend, by route,
	// backend, and outcome ("success", or "failure" for a timeout,
	// connection error, or 5xx). Each retry attempt counts separately.
	BackendRequests *prometheus.CounterVec

	// BackendEjections counts passive health ejections: a backend taken
	// out of rotation after consecutive failed requests.
	BackendEjections *prometheus.CounterVec

	// HealthChecks counts active health probes, by route, backend, and
	// result ("success" or "failure").
	HealthChecks *prometheus.CounterVec

	// TransformsApplied counts requests a route's transformation changed,
	// by route and kind: "path" (strip_prefix or rewrite changed the
	// path), "query", "request_headers", or "response_headers". A
	// request counts once per kind.
	TransformsApplied *prometheus.CounterVec

	// AdminRequests counts admin API requests by endpoint (the route
	// pattern, e.g. "POST /admin/v1/reload", never a client or backend
	// ID) and response status code.
	AdminRequests *prometheus.CounterVec

	// AdminAuthFailures counts admin requests refused before reaching an
	// endpoint, by reason: "missing_credentials", "invalid_token",
	// "certificate_not_allowed", "ip_not_allowed", or "rate_limited" (a
	// source IP over its failed-authentication limit).
	AdminAuthFailures *prometheus.CounterVec

	// AccessBlocked counts requests rejected by access control, by
	// reason: "deny_list", "not_in_allowlist", "auto_ban", or
	// "manual_ban". Nothing is counted without access control configured.
	AccessBlocked *prometheus.CounterVec

	// BansIssued counts bans issued, by source: "auto" (auto-ban) or
	// "manual" (the admin API). Each instance counts the bans it issued.
	BansIssued *prometheus.CounterVec

	activeBans *activeBansCollector

	// VariantRequests, VariantErrors, and VariantDuration count the
	// requests each variant of a split route served, those that ended in
	// a 5xx, and their latency, by route and variant. Upgraded WebSocket
	// connections aren't counted.
	VariantRequests *prometheus.CounterVec
	VariantErrors   *prometheus.CounterVec
	VariantDuration *prometheus.HistogramVec

	// VariantRollbacks counts variants rolled back, by route, variant,
	// and trigger: "error_rate" or "latency" (automatic), or "manual".
	VariantRollbacks *prometheus.CounterVec

	variantWeights *variantWeightCollector

	// FaultsInjected counts faults injected into backend attempts, by
	// route and fault: "delay", "abort", or "reset". An attempt given a
	// delay and an abort counts once for each.
	FaultsInjected *prometheus.CounterVec

	faults *faultCollector

	// ValidationRequests counts requests checked against a route's
	// OpenAPI spec, by route and result: "passed", "rejected" (invalid,
	// in enforce mode), "report_only" (invalid, forwarded anyway), or
	// "unmatched" (no operation matched, forwarded unchecked). Requests
	// never validated — on routes without validation, WebSocket
	// upgrades, health checks — aren't counted.
	ValidationRequests *prometheus.CounterVec

	// ValidationRejected and ValidationReportOnly count invalid requests
	// rejected in enforce mode and forwarded in report_only mode, by route
	// and reason: "unknown_operation", "content_type", "body_too_large",
	// "parameter", "body", "timeout", or "internal".
	ValidationRejected   *prometheus.CounterVec
	ValidationReportOnly *prometheus.CounterVec

	// ValidationDuration is how long checking a request against its
	// route's spec took, reading its body included, by route.
	ValidationDuration *prometheus.HistogramVec

	// CompressionResponses counts responses the gateway compressed, by
	// route and algorithm ("gzip", "br"). CompressionSkipped counts
	// responses on routes with compression enabled that went out
	// uncompressed, by route and reason: "too_small", "type",
	// "already_encoded", "no_transform", "range", "streaming",
	// "client_no_support", "no_body" (HEAD, 204, 304), or "policy"
	// (skip_paths, skip_when_authenticated). Routes without compression
	// aren't counted at all.
	CompressionResponses *prometheus.CounterVec
	CompressionSkipped   *prometheus.CounterVec

	// CompressionBytesIn and CompressionBytesOut are the bytes of the
	// compressed responses' bodies before and after compression, by
	// route and algorithm; their ratio is what compression saves.
	CompressionBytesIn  *prometheus.CounterVec
	CompressionBytesOut *prometheus.CounterVec

	// CompressionRatio is each compressed response's size after
	// compression over its size before (0.2: a fifth of the original),
	// and CompressionDuration the time spent compressing it, both by
	// route and algorithm.
	CompressionRatio    *prometheus.HistogramVec
	CompressionDuration *prometheus.HistogramVec

	// IntrospectionCalls counts calls to the token introspection
	// endpoint, by result: "active", "inactive", or "error" (no usable
	// answer: unreachable, timed out, a non-200, or a malformed body).
	// Calls the circuit breaker refused aren't made, so aren't counted.
	IntrospectionCalls *prometheus.CounterVec

	// IntrospectionCache counts tokens looked up, by result: "hit" and
	// "negative_hit" (answered from the cache, active or inactive),
	// "miss" (the endpoint was asked, or a call already under way was
	// joined), and "stale" (the endpoint couldn't answer, and
	// stale_while_error accepted an older result).
	IntrospectionCache *prometheus.CounterVec

	// IntrospectionDuration is how long introspection calls took.
	IntrospectionDuration prometheus.Histogram

	// IntrospectionRateLimited counts tokens not introspected because
	// their source address was over per_ip_rate_limit.
	IntrospectionRateLimited prometheus.Counter

	introspectionBreaker *introspectionBreakerCollector

	// GRPCRequests counts gRPC calls on gRPC routes by route, service,
	// method, and the status code they ended with ("OK",
	// "RESOURCE_EXHAUSTED", ...) — calls the gateway refused included.
	// Service and method come from the client, so each route records at
	// most a bounded number of distinct ones; the rest are "_other".
	GRPCRequests *prometheus.CounterVec

	// GRPCActiveStreams is the number of gRPC calls in flight, by route,
	// service, and method.
	GRPCActiveStreams *prometheus.GaugeVec

	// GRPCMessagesReceived and GRPCMessagesSent count the messages
	// relayed from clients to backends and back, by route, service, and
	// method, as they cross: a long-lived stream shows up while it runs.
	GRPCMessagesReceived *prometheus.CounterVec
	GRPCMessagesSent     *prometheus.CounterVec

	// GRPCBytes counts message bytes relayed (length prefixes included),
	// by route, service, method, and direction: "received" from clients
	// or "sent" to them.
	GRPCBytes *prometheus.CounterVec

	// GRPCDuration is how long gRPC calls lasted, from the gateway taking
	// them to their final status, by route, service, and method.
	GRPCDuration *prometheus.HistogramVec

	// MirrorRequests counts mirrored requests sent to a shadow backend,
	// by route and shadow backend.
	MirrorRequests *prometheus.CounterVec

	// MirrorDropped counts requests chosen for mirroring that weren't
	// sent, by route and reason: "queue_full" (the route's mirror queue
	// was full), "body_too_large" (over max_body_bytes), "auto_disabled"
	// (mirroring was paused), "circuit_open" (every shadow backend's
	// circuit was open), or "shutdown".
	MirrorDropped *prometheus.CounterVec

	// MirrorFailures counts mirrored requests that got no response, by
	// route, shadow backend, and reason: "error", "timeout", or "panic".
	MirrorFailures *prometheus.CounterVec

	// MirrorResponses counts shadow backends' responses, by route, shadow
	// backend, and status code, and MirrorDuration is how long they took
	// to arrive.
	MirrorResponses *prometheus.CounterVec
	MirrorDuration  *prometheus.HistogramVec

	// MirrorCompare counts comparisons of mirrored responses with the
	// primary's, by route and result: "match", "mismatch", or "skipped"
	// (nothing compared differed, but the bodies couldn't be compared).
	// MirrorMismatches counts mismatches by route and reason: "status",
	// "header", "body", or "latency"; one with several counts for each.
	MirrorCompare    *prometheus.CounterVec
	MirrorMismatches *prometheus.CounterVec

	// MirrorLatencyDifference is each compared mirrored response's
	// latency minus the primary's, by route: positive when the shadow
	// backend was slower.
	MirrorLatencyDifference *prometheus.HistogramVec

	mirrors *mirrorCollector

	// DiscoveryRefreshes counts service discovery results, by backend
	// group, source (dns, file, consul, kubernetes), and result: "success"
	// (a usable set of instances) or "failure" (an error, or an empty
	// result refused). DiscoveryLastSuccess is the Unix time of each
	// group's last successful refresh.
	DiscoveryRefreshes   *prometheus.CounterVec
	DiscoveryLastSuccess *prometheus.GaugeVec

	// DiscoveryInstances is how many instances each backend group has
	// discovered (after address filtering and max_instances), by group
	// and source. DiscoveryChanges counts instances added and removed,
	// by group, source, and change ("added", "removed").
	DiscoveryInstances *prometheus.GaugeVec
	DiscoveryChanges   *prometheus.CounterVec

	// DiscoveryEmptyRejected counts empty results a backend group refused
	// (allow_empty is off), keeping its instances, by group and source.
	// DiscoveryRejectedAddresses counts discovered addresses the address
	// policy refused, by group, source, and reason (invalid, not_ip,
	// blocked, not_allowed).
	DiscoveryEmptyRejected     *prometheus.CounterVec
	DiscoveryRejectedAddresses *prometheus.CounterVec

	// DiscoveryDNSLookupDuration is how long DNS discovery lookups took,
	// by group and record type. DiscoveryReconnects counts Consul
	// blocking queries and Kubernetes watches that dropped and were
	// started again, by group and source.
	DiscoveryDNSLookupDuration *prometheus.HistogramVec
	DiscoveryReconnects        *prometheus.CounterVec

	// QuotaExceeded counts requests refused because a quota ran out, by
	// tier, route, and the period that ran out. QuotaConsumed counts the
	// quota units requests used, by tier and route. Neither has a client
	// label: per-client usage is in the admin API, so the number of
	// series stays bounded by the config however many clients there are.
	QuotaExceeded *prometheus.CounterVec
	QuotaConsumed *prometheus.CounterVec

	// QuotaSoftLimitWarnings counts soft limits crossed, by tier, route,
	// period, and threshold (a percentage): once per client per crossing,
	// by the request whose increment crossed it, on whichever instance.
	QuotaSoftLimitWarnings *prometheus.CounterVec

	// QuotaStoreErrors counts quota store failures, by operation (check
	// or commit) and what was done about it (allowed, refused, or
	// uncounted).
	QuotaStoreErrors *prometheus.CounterVec

	quotaHot *quotaHotCollector

	// ManagedKeyAuthSuccesses and ManagedKeyAuthFailures count managed API
	// key checks, failures by a fixed set of reasons (unknown, revoked,
	// disabled, expired, scope, cidr, rate_limited, unavailable). Neither
	// says which key: that's in traces, by id.
	ManagedKeyAuthSuccesses prometheus.Counter
	ManagedKeyAuthFailures  *prometheus.CounterVec

	// ManagedKeyPropagation is how long after a key changed (a revocation,
	// say) this instance noticed and dropped its cache.
	ManagedKeyPropagation prometheus.Histogram

	// ManagedKeyRotations counts secrets rotated through this instance.
	ManagedKeyRotations prometheus.Counter

	managedKeys *managedKeysCollector

	backends *backendCollector
}

// MirrorState is a mirroring route's live state, for /metrics.
type MirrorState struct {
	Route        string
	QueueDepth   int
	InFlight     int
	AutoDisabled bool
	Breakers     []MirrorBreaker
}

// MirrorBreaker is a shadow backend's circuit breaker state: 0 (closed),
// 1 (open), 2 (half-open).
type MirrorBreaker struct {
	Backend string
	State   int
}

// mirrorCollector reports, at scrape time, each mirroring route's queue
// depth, mirrored requests in flight, auto_disable state, and shadow
// backends' circuit breaker states.
type mirrorCollector struct {
	queue, inFlight, disabled, breaker *prometheus.Desc
	source                             atomic.Pointer[func() []MirrorState]
}

func (c *mirrorCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.queue
	ch <- c.inFlight
	ch <- c.disabled
	ch <- c.breaker
}

func (c *mirrorCollector) Collect(ch chan<- prometheus.Metric) {
	src := c.source.Load()
	if src == nil {
		return
	}
	for _, s := range (*src)() {
		ch <- prometheus.MustNewConstMetric(c.queue, prometheus.GaugeValue, float64(s.QueueDepth), s.Route)
		ch <- prometheus.MustNewConstMetric(c.inFlight, prometheus.GaugeValue, float64(s.InFlight), s.Route)
		ch <- prometheus.MustNewConstMetric(c.disabled, prometheus.GaugeValue, boolValue(s.AutoDisabled), s.Route)
		for _, b := range s.Breakers {
			ch <- prometheus.MustNewConstMetric(c.breaker, prometheus.GaugeValue, float64(b.State), s.Route, b.Backend)
		}
	}
}

// SetMirrorSource tells /metrics where to read the mirroring routes'
// live state.
func (m *Metrics) SetMirrorSource(src func() []MirrorState) {
	m.mirrors.source.Store(&src)
}

// MirrorStateCollector is the collector behind gatekeeper_mirror_queue_depth,
// gatekeeper_mirror_in_flight, gatekeeper_mirror_auto_disabled, and
// gatekeeper_mirror_circuit_breaker_state, exposed for tests.
func (m *Metrics) MirrorStateCollector() prometheus.Collector { return m.mirrors }

// introspectionBreakerCollector reports the introspection endpoint's
// circuit breaker state at scrape time.
type introspectionBreakerCollector struct {
	desc   *prometheus.Desc
	source atomic.Pointer[func() (int, bool)]
}

func (c *introspectionBreakerCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c *introspectionBreakerCollector) Collect(ch chan<- prometheus.Metric) {
	src := c.source.Load()
	if src == nil {
		return
	}
	if state, ok := (*src)(); ok {
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(state))
	}
}

// SetIntrospectionBreakerSource tells /metrics where to read the
// introspection circuit breaker's state; src returns false while no
// endpoint is configured, and the gauge is then left out.
func (m *Metrics) SetIntrospectionBreakerSource(src func() (int, bool)) {
	m.introspectionBreaker.source.Store(&src)
}

// IntrospectionBreakerCollector is the collector behind
// gatekeeper_introspection_circuit_breaker_state, exposed for tests.
func (m *Metrics) IntrospectionBreakerCollector() prometheus.Collector {
	return m.introspectionBreaker
}

// FaultRoute is how many fault rules are in force on a route.
type FaultRoute struct {
	Route string
	Rules int
}

// faultCollector reports, at scrape time, whether fault injection is
// active — any rule in force, with the kill switch on — and how many
// rules are in force on each route, so an injection left running can't
// go unnoticed on a dashboard.
type faultCollector struct {
	active, rules *prometheus.Desc
	source        atomic.Pointer[func() []FaultRoute]
}

func (c *faultCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.active
	ch <- c.rules
}

func (c *faultCollector) Collect(ch chan<- prometheus.Metric) {
	var routes []FaultRoute
	if src := c.source.Load(); src != nil {
		routes = (*src)()
	}
	active := 0.0
	for _, r := range routes {
		if r.Rules > 0 {
			active = 1
		}
		ch <- prometheus.MustNewConstMetric(c.rules, prometheus.GaugeValue, float64(r.Rules), r.Route)
	}
	ch <- prometheus.MustNewConstMetric(c.active, prometheus.GaugeValue, active)
}

// SetFaultSource tells /metrics where to read the fault rules in force.
func (m *Metrics) SetFaultSource(src func() []FaultRoute) {
	m.faults.source.Store(&src)
}

// FaultCollector is the collector behind gatekeeper_fault_injection_active
// and gatekeeper_fault_injection_rules, exposed for tests.
func (m *Metrics) FaultCollector() prometheus.Collector { return m.faults }

// VariantWeight is a variant's current share of its route's traffic.
type VariantWeight struct {
	Route, Variant string
	Weight         int
}

// variantWeightCollector reports every split route's current weights at
// scrape time, so rollout steps and rollbacks show up without anything
// having to push them.
type variantWeightCollector struct {
	desc   *prometheus.Desc
	source atomic.Pointer[func() []VariantWeight]
}

func (c *variantWeightCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c *variantWeightCollector) Collect(ch chan<- prometheus.Metric) {
	src := c.source.Load()
	if src == nil {
		return
	}
	for _, w := range (*src)() {
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(w.Weight), w.Route, w.Variant)
	}
}

// SetVariantWeightSource tells /metrics where to read split routes'
// current weights.
func (m *Metrics) SetVariantWeightSource(src func() []VariantWeight) {
	m.variantWeights.source.Store(&src)
}

// VariantWeightCollector is the collector behind
// gatekeeper_variant_weight_percent, exposed for tests.
func (m *Metrics) VariantWeightCollector() prometheus.Collector { return m.variantWeights }

// activeBansCollector reports the number of active bans, read from the
// shared store at scrape time, so every instance reports the same
// fleet-wide number and an expired ban stops counting on its own.
type activeBansCollector struct {
	desc   *prometheus.Desc
	source atomic.Pointer[func() (int, bool)]
}

func (c *activeBansCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c *activeBansCollector) Collect(ch chan<- prometheus.Metric) {
	src := c.source.Load()
	if src == nil {
		return
	}
	if n, ok := (*src)(); ok {
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(n))
	}
}

// SetActiveBansSource tells /metrics how to count active bans. src
// returns false when there's nothing to report (access control isn't
// configured, or the store can't be read), and the gauge is then left
// out of the scrape.
func (m *Metrics) SetActiveBansSource(src func() (int, bool)) {
	m.activeBans.source.Store(&src)
}

// ActiveBansCollector is the collector behind
// gatekeeper_access_control_active_bans, exposed for tests.
func (m *Metrics) ActiveBansCollector() prometheus.Collector { return m.activeBans }

// BackendState is one backend's live state, as reported by the load
// balancer when /metrics is scraped.
type BackendState struct {
	Route, Backend string
	Healthy        bool  // passing health checks and not ejected
	InRotation     bool  // healthy and not draining
	Draining       bool  // removed by a reload, finishing in-flight work
	InFlight       int64 // requests and WebSocket connections in flight
	BreakerState   int   // circuitbreaker.State, or -1 with no breaker
}

// backendCollector turns the load balancer's backend states into
// gauges at scrape time, so they're never stale and a backend removed by
// a reload simply stops being reported.
type backendCollector struct {
	source atomic.Pointer[func() []BackendState]

	up, active, breaker, draining, inRotation *prometheus.Desc
}

func newBackendCollector() *backendCollector {
	return &backendCollector{
		up: prometheus.NewDesc("gatekeeper_backend_up",
			"1 if the backend is healthy (passing health checks, not ejected), 0 if not.", []string{"route", "backend"}, nil),
		active: prometheus.NewDesc("gatekeeper_backend_active_connections",
			"Requests and WebSocket connections currently in flight to the backend.", []string{"route", "backend"}, nil),
		breaker: prometheus.NewDesc("gatekeeper_backend_circuit_breaker_state",
			"Per-backend circuit breaker state: 0=closed, 1=open, 2=half-open.", []string{"route", "backend"}, nil),
		draining: prometheus.NewDesc("gatekeeper_backend_draining",
			"1 while a backend removed by a config reload finishes its in-flight requests.", []string{"route", "backend"}, nil),
		inRotation: prometheus.NewDesc("gatekeeper_route_backends_in_rotation",
			"Number of the route's backends currently receiving new traffic.", []string{"route"}, nil),
	}
}

func (c *backendCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.up
	ch <- c.active
	ch <- c.breaker
	ch <- c.draining
	ch <- c.inRotation
}

func (c *backendCollector) Collect(ch chan<- prometheus.Metric) {
	src := c.source.Load()
	if src == nil {
		return
	}
	rotation := map[string]float64{}
	for _, b := range (*src)() {
		ch <- prometheus.MustNewConstMetric(c.up, prometheus.GaugeValue, boolValue(b.Healthy), b.Route, b.Backend)
		ch <- prometheus.MustNewConstMetric(c.active, prometheus.GaugeValue, float64(b.InFlight), b.Route, b.Backend)
		ch <- prometheus.MustNewConstMetric(c.draining, prometheus.GaugeValue, boolValue(b.Draining), b.Route, b.Backend)
		if b.BreakerState >= 0 {
			ch <- prometheus.MustNewConstMetric(c.breaker, prometheus.GaugeValue, float64(b.BreakerState), b.Route, b.Backend)
		}
		if _, ok := rotation[b.Route]; !ok {
			rotation[b.Route] = 0
		}
		if b.InRotation {
			rotation[b.Route]++
		}
	}
	for route, n := range rotation {
		ch <- prometheus.MustNewConstMetric(c.inRotation, prometheus.GaugeValue, n, route)
	}
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// SetBackendSource tells /metrics where to read backend state from (the
// load balancer's registry).
func (m *Metrics) SetBackendSource(src func() []BackendState) {
	m.backends.source.Store(&src)
}

// BackendStateCollector is the collector behind the per-backend gauges,
// exposed for tests.
func (m *Metrics) BackendStateCollector() prometheus.Collector { return m.backends }

// certExpiryCollector reports seconds until the server certificate
// expires, computed at scrape time so it keeps counting down between
// reloads. It reports nothing until a certificate has been loaded.
type certExpiryCollector struct {
	desc     *prometheus.Desc
	notAfter atomic.Int64 // unix nanoseconds; 0 = no certificate loaded
}

func (c *certExpiryCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c *certExpiryCollector) Collect(ch chan<- prometheus.Metric) {
	na := c.notAfter.Load()
	if na == 0 {
		return
	}
	ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, time.Until(time.Unix(0, na)).Seconds())
}

// SetServerCertificateExpiry records the NotAfter time of the server
// certificate currently in use.
func (m *Metrics) SetServerCertificateExpiry(notAfter time.Time) {
	m.certExpiry.notAfter.Store(notAfter.UnixNano())
}

// ServerCertificateExpiry is the collector behind
// gatekeeper_tls_certificate_expiry_seconds, exposed for tests.
func (m *Metrics) ServerCertificateExpiry() prometheus.Collector {
	return m.certExpiry
}

// New creates and registers all of Gatekeeper's collectors.
func New() *Metrics {
	registry := prometheus.NewRegistry()

	m := &Metrics{
		registry: registry,
		RequestsAllowed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_requests_allowed_total",
			Help: "Total number of requests allowed by the rate limiter, by client and tier.",
		}, []string{"client", "tier"}),
		RequestsRejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_requests_rejected_total",
			Help: "Total number of requests rejected by the rate limiter, by client and tier.",
		}, []string{"client", "tier"}),
		LimiterRemaining: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gatekeeper_limiter_remaining",
			Help: "Requests remaining in the client's current bucket/window, as of the last check.",
		}, []string{"client", "tier"}),
		RequestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gatekeeper_request_duration_seconds",
			Help:    "End-to-end latency of requests handled by the gateway (rejections included), by route and status code, including the proxied backend call. WebSocket connections are excluded.",
			Buckets: prometheus.DefBuckets,
		}, []string{"route", "status"}),
		ProxyRetries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_proxy_retries_total",
			Help: "Total number of retry attempts made against backend services, by route. Excludes each request's initial attempt.",
		}, []string{"route"}),
		ProxyOutcomes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_proxy_request_outcomes_total",
			Help: "Final outcome of each proxied request after any retries, by route and outcome (success or failure). Counted once per request regardless of attempt count.",
		}, []string{"route", "outcome"}),
		CacheHits: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_cache_hits_total",
			Help: "Total number of GET requests served from the response cache without reaching the backend, by route.",
		}, []string{"route"}),
		CacheMisses: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_cache_misses_total",
			Help: "Total number of cache-eligible GET requests that were not found in the response cache and were forwarded to the backend, by route.",
		}, []string{"route"}),
		CircuitBreakerState: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gatekeeper_circuit_breaker_state",
			Help: "Current circuit breaker state per route: 0=closed, 1=open, 2=half-open.",
		}, []string{"route"}),
		CircuitBreakerRejections: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_circuit_breaker_rejections_total",
			Help: "Total number of requests failed fast because a route's circuit breaker was open, by route.",
		}, []string{"route"}),
		AuthRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_auth_requests_total",
			Help: "Total number of authentication decisions, by method (api_key or jwt) and result (success or failure).",
		}, []string{"method", "result"}),
		WebSocketActive: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gatekeeper_websocket_active_connections",
			Help: "Number of currently open proxied WebSocket connections, by route.",
		}, []string{"route"}),
		WebSocketOpened: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_websocket_connections_opened_total",
			Help: "Total number of WebSocket connections that completed the upgrade handshake, by route.",
		}, []string{"route"}),
		WebSocketClosed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_websocket_connections_closed_total",
			Help: "Total number of proxied WebSocket connections that have closed, by route and reason (client, backend, idle_timeout, shutdown).",
		}, []string{"route", "reason"}),
		WebSocketRejections: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_websocket_handshake_rejections_total",
			Help: "Total number of WebSocket upgrade requests refused before a connection was established, by route and reason.",
		}, []string{"route", "reason"}),
		WebSocketDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gatekeeper_websocket_connection_duration_seconds",
			Help:    "How long proxied WebSocket connections stayed open, by route.",
			Buckets: []float64{0.1, 1, 5, 15, 30, 60, 300, 900, 1800, 3600, 7200, 14400},
		}, []string{"route"}),
		TLSHandshakes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_tls_handshakes_total",
			Help: "Total number of completed TLS handshakes on the gateway listener, by protocol version.",
		}, []string{"version"}),
		TLSHandshakeErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_tls_handshake_errors_total",
			Help: "Total number of failed TLS handshakes on the gateway listener, by reason.",
		}, []string{"reason"}),
		MTLSVerifications: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_mtls_verifications_total",
			Help: "Total number of client certificate verifications during the TLS handshake, by result and reason.",
		}, []string{"result", "reason"}),
		TLSCertificateReloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_tls_certificate_reloads_total",
			Help: "Total number of server certificate load attempts, by result (success or failure).",
		}, []string{"result"}),
		BackendRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_backend_requests_total",
			Help: "Total number of attempts sent to each backend, by route, backend, and outcome (success or failure). Retries count separately.",
		}, []string{"route", "backend", "outcome"}),
		BackendEjections: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_backend_ejections_total",
			Help: "Total number of times a backend was taken out of rotation by passive health checking.",
		}, []string{"route", "backend"}),
		HealthChecks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_backend_health_checks_total",
			Help: "Total number of active health check probes, by route, backend, and result (success or failure).",
		}, []string{"route", "backend", "result"}),
		TransformsApplied: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_transforms_applied_total",
			Help: "Total number of requests a route transformation changed, by route and kind (path, query, request_headers, response_headers).",
		}, []string{"route", "kind"}),
		AdminRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_admin_requests_total",
			Help: "Total number of admin API requests, by endpoint and response status code.",
		}, []string{"endpoint", "status"}),
		AdminAuthFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_admin_auth_failures_total",
			Help: "Total number of admin API requests refused before reaching an endpoint, by reason.",
		}, []string{"reason"}),
		AccessBlocked: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_access_control_blocked_total",
			Help: "Total number of requests rejected by IP access control, by reason (deny_list, not_in_allowlist, auto_ban, manual_ban).",
		}, []string{"reason"}),
		BansIssued: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_access_control_bans_total",
			Help: "Total number of client address bans issued by this instance, by source (auto or manual).",
		}, []string{"source"}),
		VariantRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_variant_requests_total",
			Help: "Total number of requests each variant of a split route served, by route and variant.",
		}, []string{"route", "variant"}),
		VariantErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_variant_errors_total",
			Help: "Total number of requests each variant of a split route answered with a 5xx, by route and variant.",
		}, []string{"route", "variant"}),
		VariantDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gatekeeper_variant_request_duration_seconds",
			Help:    "Latency of requests served by each variant of a split route, by route and variant.",
			Buckets: prometheus.DefBuckets,
		}, []string{"route", "variant"}),
		VariantRollbacks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_variant_rollbacks_total",
			Help: "Total number of times a variant of a split route was rolled back, by route, variant, and trigger (error_rate, latency, manual).",
		}, []string{"route", "variant", "trigger"}),
		variantWeights: &variantWeightCollector{
			desc: prometheus.NewDesc("gatekeeper_variant_weight_percent",
				"Current share of a split route's traffic each variant gets, in percent.", []string{"route", "variant"}, nil),
		},
		FaultsInjected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_faults_injected_total",
			Help: "Total number of faults injected into backend attempts, by route and fault (delay, abort, reset).",
		}, []string{"route", "fault"}),
		faults: &faultCollector{
			active: prometheus.NewDesc("gatekeeper_fault_injection_active",
				"1 while any fault injection rule is in force, else 0.", nil, nil),
			rules: prometheus.NewDesc("gatekeeper_fault_injection_rules",
				"Number of fault injection rules in force on a route.", []string{"route"}, nil),
		},
		ValidationRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_validation_requests_total",
			Help: "Total number of requests checked against a route's OpenAPI spec, by route and result (passed, rejected, report_only, unmatched).",
		}, []string{"route", "result"}),
		ValidationRejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_validation_rejected_total",
			Help: "Total number of requests rejected by OpenAPI validation in enforce mode, by route and reason.",
		}, []string{"route", "reason"}),
		ValidationReportOnly: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_validation_report_only_violations_total",
			Help: "Total number of requests that failed OpenAPI validation in report_only mode and were forwarded anyway, by route and reason.",
		}, []string{"route", "reason"}),
		ValidationDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gatekeeper_validation_duration_seconds",
			Help:    "Time spent checking requests against a route's OpenAPI spec, reading the body included, by route.",
			Buckets: []float64{0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25},
		}, []string{"route"}),
		CompressionResponses: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_compression_responses_total",
			Help: "Total number of responses the gateway compressed, by route and algorithm (gzip, br).",
		}, []string{"route", "algorithm"}),
		CompressionSkipped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_compression_skipped_total",
			Help: "Total number of responses on routes with compression enabled that went out uncompressed, by route and reason.",
		}, []string{"route", "reason"}),
		CompressionBytesIn: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_compression_bytes_in_total",
			Help: "Total bytes of compressed responses' bodies before compression, by route and algorithm.",
		}, []string{"route", "algorithm"}),
		CompressionBytesOut: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_compression_bytes_out_total",
			Help: "Total bytes of compressed responses' bodies after compression, by route and algorithm.",
		}, []string{"route", "algorithm"}),
		CompressionRatio: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gatekeeper_compression_ratio",
			Help:    "Compressed size over original size of each compressed response, by route and algorithm.",
			Buckets: []float64{0.05, 0.1, 0.15, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1},
		}, []string{"route", "algorithm"}),
		CompressionDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gatekeeper_compression_duration_seconds",
			Help:    "Time spent compressing each compressed response, by route and algorithm.",
			Buckets: []float64{0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1},
		}, []string{"route", "algorithm"}),
		IntrospectionCalls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_introspection_calls_total",
			Help: "Total number of calls to the token introspection endpoint, by result (active, inactive, error).",
		}, []string{"result"}),
		IntrospectionCache: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_introspection_cache_total",
			Help: "Total number of introspected token lookups, by result (hit, negative_hit, miss, stale).",
		}, []string{"result"}),
		IntrospectionDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "gatekeeper_introspection_duration_seconds",
			Help:    "Latency of calls to the token introspection endpoint.",
			Buckets: []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
		}),
		IntrospectionRateLimited: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "gatekeeper_introspection_rate_limited_total",
			Help: "Total number of tokens not introspected because their source address was over the per-IP introspection limit.",
		}),
		introspectionBreaker: &introspectionBreakerCollector{
			desc: prometheus.NewDesc("gatekeeper_introspection_circuit_breaker_state",
				"Introspection endpoint circuit breaker state: 0=closed, 1=open, 2=half-open.", nil, nil),
		},
		activeBans: &activeBansCollector{
			desc: prometheus.NewDesc("gatekeeper_access_control_active_bans",
				"Number of client addresses currently banned, across every instance sharing the store.", nil, nil),
		},
		GRPCRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_grpc_requests_total",
			Help: "Total number of gRPC calls on gRPC routes, by route, service, method, and gRPC status code.",
		}, []string{"route", "service", "method", "code"}),
		GRPCActiveStreams: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gatekeeper_grpc_active_streams",
			Help: "Number of gRPC calls currently in flight, by route, service, and method.",
		}, []string{"route", "service", "method"}),
		GRPCMessagesReceived: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_grpc_messages_received_total",
			Help: "Total number of gRPC messages received from clients and relayed to backends, by route, service, and method.",
		}, []string{"route", "service", "method"}),
		GRPCMessagesSent: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_grpc_messages_sent_total",
			Help: "Total number of gRPC messages relayed from backends and sent to clients, by route, service, and method.",
		}, []string{"route", "service", "method"}),
		GRPCBytes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_grpc_bytes_total",
			Help: "Total gRPC message bytes relayed, by route, service, method, and direction (received from clients, sent to clients).",
		}, []string{"route", "service", "method", "direction"}),
		GRPCDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gatekeeper_grpc_request_duration_seconds",
			Help:    "Duration of gRPC calls on gRPC routes, by route, service, and method.",
			Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300, 1800, 3600},
		}, []string{"route", "service", "method"}),
		MirrorRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_mirror_requests_total",
			Help: "Total number of mirrored requests sent to a shadow backend, by route and shadow backend.",
		}, []string{"route", "backend"}),
		MirrorDropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_mirror_dropped_total",
			Help: "Total number of requests chosen for mirroring that weren't sent, by route and reason (queue_full, body_too_large, auto_disabled, circuit_open, shutdown).",
		}, []string{"route", "reason"}),
		MirrorFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_mirror_failures_total",
			Help: "Total number of mirrored requests that got no response, by route, shadow backend, and reason (error, timeout, panic).",
		}, []string{"route", "backend", "reason"}),
		MirrorResponses: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_mirror_responses_total",
			Help: "Total number of shadow backend responses to mirrored requests, by route, shadow backend, and status code.",
		}, []string{"route", "backend", "code"}),
		MirrorDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gatekeeper_mirror_duration_seconds",
			Help:    "Time shadow backends took to answer mirrored requests, by route and shadow backend.",
			Buckets: prometheus.DefBuckets,
		}, []string{"route", "backend"}),
		MirrorCompare: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_mirror_compare_total",
			Help: "Total number of mirrored responses compared with the primary's, by route and result (match, mismatch, skipped).",
		}, []string{"route", "result"}),
		MirrorMismatches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_mirror_compare_mismatches_total",
			Help: "Total number of mirrored responses that differed from the primary's, by route and reason (status, header, body, latency).",
		}, []string{"route", "reason"}),
		MirrorLatencyDifference: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gatekeeper_mirror_latency_difference_seconds",
			Help:    "Compared mirrored responses' latency minus the primary's, by route; positive when the shadow backend was slower.",
			Buckets: []float64{-1, -0.5, -0.25, -0.1, -0.05, -0.025, -0.01, 0, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1},
		}, []string{"route"}),
		mirrors: &mirrorCollector{
			queue: prometheus.NewDesc("gatekeeper_mirror_queue_depth",
				"Mirrored requests waiting for a worker, by route.", []string{"route"}, nil),
			inFlight: prometheus.NewDesc("gatekeeper_mirror_in_flight",
				"Mirrored requests being sent right now, by route.", []string{"route"}, nil),
			disabled: prometheus.NewDesc("gatekeeper_mirror_auto_disabled",
				"1 while a route's mirroring is paused by auto_disable, 0 otherwise.", []string{"route"}, nil),
			breaker: prometheus.NewDesc("gatekeeper_mirror_circuit_breaker_state",
				"Shadow backend circuit breaker state: 0=closed, 1=open, 2=half-open, by route and shadow backend.", []string{"route", "backend"}, nil),
		},
		DiscoveryRefreshes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_discovery_refreshes_total",
			Help: "Total number of service discovery results, by backend group, source, and result (success, failure).",
		}, []string{"group", "source", "result"}),
		DiscoveryLastSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gatekeeper_discovery_last_success_timestamp_seconds",
			Help: "Unix time of each backend group's last successful service discovery refresh, by group and source.",
		}, []string{"group", "source"}),
		DiscoveryInstances: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gatekeeper_discovery_instances",
			Help: "Number of instances each backend group has discovered, by group and source.",
		}, []string{"group", "source"}),
		DiscoveryChanges: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_discovery_instance_changes_total",
			Help: "Total number of discovered instances added to and removed from backend groups, by group, source, and change (added, removed).",
		}, []string{"group", "source", "change"}),
		DiscoveryEmptyRejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_discovery_empty_rejected_total",
			Help: "Total number of empty service discovery results refused (allow_empty is false), keeping the group's instances, by group and source.",
		}, []string{"group", "source"}),
		DiscoveryRejectedAddresses: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_discovery_rejected_addresses_total",
			Help: "Total number of discovered addresses refused by the address policy, by group, source, and reason (invalid, not_ip, blocked, not_allowed).",
		}, []string{"group", "source", "reason"}),
		DiscoveryDNSLookupDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gatekeeper_discovery_dns_lookup_duration_seconds",
			Help:    "Duration of DNS service discovery lookups, by group and record type.",
			Buckets: []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		}, []string{"group", "record_type"}),
		DiscoveryReconnects: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_discovery_watch_reconnects_total",
			Help: "Total number of service discovery watches and blocking queries that dropped and were started again, by group and source.",
		}, []string{"group", "source"}),
		QuotaExceeded: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_quota_exceeded_total",
			Help: "Total number of requests refused with 429 because a usage quota ran out, by tier, route, and period.",
		}, []string{"tier", "route", "period"}),
		QuotaConsumed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_quota_consumed_units_total",
			Help: "Total quota units used by requests that counted toward a quota, by tier and route.",
		}, []string{"tier", "route"}),
		QuotaSoftLimitWarnings: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_quota_soft_limit_warnings_total",
			Help: "Total number of quota soft limits crossed, by tier, route, period, and threshold percentage.",
		}, []string{"tier", "route", "period", "threshold"}),
		QuotaStoreErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_quota_store_errors_total",
			Help: "Total number of quota store failures, by operation (check, commit) and outcome (allowed, refused, uncounted).",
		}, []string{"operation", "outcome"}),
		ManagedKeyAuthSuccesses: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "gatekeeper_managed_key_auth_successes_total",
			Help: "Total number of requests authenticated with a managed API key.",
		}),
		ManagedKeyAuthFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatekeeper_managed_key_auth_failures_total",
			Help: "Total number of API keys refused by the managed key check, by reason (unknown, revoked, disabled, expired, scope, cidr, rate_limited, unavailable).",
		}, []string{"reason"}),
		ManagedKeyPropagation: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "gatekeeper_managed_key_propagation_seconds",
			Help:    "Time from a managed API key change, such as a revocation, to this instance dropping its cached keys.",
			Buckets: []float64{.05, .1, .25, .5, 1, 1.5, 2, 3, 5, 10, 30},
		}),
		ManagedKeyRotations: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "gatekeeper_managed_key_rotations_total",
			Help: "Total number of managed API key secrets rotated through this instance.",
		}),
		managedKeys: newManagedKeysCollector(),
		quotaHot: &quotaHotCollector{desc: prometheus.NewDesc("gatekeeper_quota_clients_above_threshold",
			"Number of clients that have used at least 80% of a calendar quota period in its current window, by tier, group (\"-\" for the account-wide quota), and period.",
			[]string{"tier", "group", "period"}, nil)},
		backends: newBackendCollector(),
		certExpiry: &certExpiryCollector{
			desc: prometheus.NewDesc("gatekeeper_tls_certificate_expiry_seconds",
				"Seconds until the server certificate currently in use expires (negative once expired).", nil, nil),
		},
	}

	registry.MustRegister(
		m.RequestsAllowed,
		m.RequestsRejected,
		m.LimiterRemaining,
		m.RequestDuration,
		m.ProxyRetries,
		m.ProxyOutcomes,
		m.CacheHits,
		m.CacheMisses,
		m.CircuitBreakerState,
		m.CircuitBreakerRejections,
		m.AuthRequests,
		m.WebSocketActive,
		m.WebSocketOpened,
		m.WebSocketClosed,
		m.WebSocketRejections,
		m.WebSocketDuration,
		m.TLSHandshakes,
		m.TLSHandshakeErrors,
		m.MTLSVerifications,
		m.TLSCertificateReloads,
		m.certExpiry,
		m.BackendRequests,
		m.BackendEjections,
		m.HealthChecks,
		m.TransformsApplied,
		m.AdminRequests,
		m.AdminAuthFailures,
		m.AccessBlocked,
		m.BansIssued,
		m.activeBans,
		m.VariantRequests,
		m.VariantErrors,
		m.VariantDuration,
		m.VariantRollbacks,
		m.variantWeights,
		m.FaultsInjected,
		m.faults,
		m.ValidationRequests,
		m.ValidationRejected,
		m.ValidationReportOnly,
		m.ValidationDuration,
		m.CompressionResponses,
		m.CompressionSkipped,
		m.CompressionBytesIn,
		m.CompressionBytesOut,
		m.CompressionRatio,
		m.CompressionDuration,
		m.IntrospectionCalls,
		m.IntrospectionCache,
		m.IntrospectionDuration,
		m.IntrospectionRateLimited,
		m.introspectionBreaker,
		m.GRPCRequests,
		m.GRPCActiveStreams,
		m.GRPCMessagesReceived,
		m.GRPCMessagesSent,
		m.GRPCBytes,
		m.GRPCDuration,
		m.MirrorRequests,
		m.MirrorDropped,
		m.MirrorFailures,
		m.MirrorResponses,
		m.MirrorDuration,
		m.MirrorCompare,
		m.MirrorMismatches,
		m.MirrorLatencyDifference,
		m.mirrors,
		m.backends,
		prometheus.NewGoCollector(),
		prometheus.NewProcessCollector(prometheus.ProcessCollectorOpts{}),
		m.DiscoveryRefreshes,
		m.DiscoveryLastSuccess,
		m.DiscoveryInstances,
		m.DiscoveryChanges,
		m.DiscoveryEmptyRejected,
		m.DiscoveryRejectedAddresses,
		m.DiscoveryDNSLookupDuration,
		m.DiscoveryReconnects,
		m.QuotaExceeded,
		m.QuotaConsumed,
		m.QuotaSoftLimitWarnings,
		m.QuotaStoreErrors,
		m.quotaHot,
		m.ManagedKeyAuthSuccesses,
		m.ManagedKeyAuthFailures,
		m.ManagedKeyPropagation,
		m.ManagedKeyRotations,
		m.managedKeys,
	)

	return m
}

// QuotaHot is how many clients of a tier are at or past 80% of one quota
// period, for /metrics.
type QuotaHot struct {
	Tier, Group, Period string
	Clients             int64
}

// quotaHotCollector reports, at scrape time, how many clients are at or
// past 80% of each quota period.
type quotaHotCollector struct {
	desc   *prometheus.Desc
	source atomic.Pointer[func() []QuotaHot]
}

func (c *quotaHotCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c *quotaHotCollector) Collect(ch chan<- prometheus.Metric) {
	src := c.source.Load()
	if src == nil {
		return
	}
	for _, h := range (*src)() {
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(h.Clients), h.Tier, h.Group, h.Period)
	}
}

// SetQuotaHotSource tells /metrics where to read how many clients are
// past 80% of their quotas.
func (m *Metrics) SetQuotaHotSource(src func() []QuotaHot) { m.quotaHot.source.Store(&src) }

// QuotaHotCollector is the collector behind
// gatekeeper_quota_clients_above_threshold, exposed for tests.
func (m *Metrics) QuotaHotCollector() prometheus.Collector { return m.quotaHot }

// Handler returns the http.Handler that should be mounted at the
// configured metrics path (default /metrics).
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}
