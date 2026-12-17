package config

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Mirror defaults, applied to a route's mirror section when the setting
// is left out.
const (
	DefaultMirrorSamplePercent = 100.0
	DefaultMirrorMaxConcurrent = 4
	DefaultMirrorQueueSize     = 64
	DefaultMirrorTimeout       = 5 * time.Second
	DefaultMirrorMaxBodyBytes  = 1 << 20 // 1 MiB

	DefaultMirrorBreakerFailures     = 5
	DefaultMirrorBreakerOpenDuration = 30 * time.Second
)

// DefaultMirrorMethods are the methods mirrored when a route leaves
// methods out: the safe ones, which shouldn't change anything on the
// shadow backend.
var DefaultMirrorMethods = []string{"GET", "HEAD", "OPTIONS"}

// safeMirrorMethods are the methods that may be mirrored without
// allow_unsafe_methods: RFC 9110's safe methods, which a well-behaved
// backend never changes state for. Every other method — POST, PUT,
// PATCH, DELETE, and any extension method — may.
var safeMirrorMethods = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true, "TRACE": true}

// Bounds on the mirror settings, so a typo can't have the gateway hold
// unbounded work or memory for traffic nobody waits on.
const (
	maxMirrorConcurrent   = 1024
	maxMirrorQueueSize    = 100000
	maxMirrorTimeout      = 5 * time.Minute
	maxMirrorBodyBytes    = 64 << 20 // 64 MiB
	maxMirrorBackends     = 16
	maxMirrorHostOverride = 255
)

// RouteMirror copies a share of a route's requests to one or more shadow
// backends, fire and forget: the client's response only ever comes from
// the route's own backends, and nothing that happens to a mirrored copy
// (an error, a timeout, a full queue, a panic) reaches the client. A
// route without this section, or with enabled false, is proxied exactly
// as before and pays nothing for it.
type RouteMirror struct {
	// Enabled turns mirroring on. Defaults to false.
	Enabled bool `yaml:"enabled"`

	// Backends are the shadow backends mirrored requests go to, in the
	// same shape as a route's backends: target, weight, and an optional
	// backend_tls of their own. At least one is required when enabled.
	Backends []BackendConfig `yaml:"backends"`

	// LBStrategy spreads mirrored requests over Backends: round_robin
	// (the default), least_connections, weighted_round_robin, random, or
	// ip_hash.
	LBStrategy string `yaml:"lb_strategy,omitempty"`

	// BackendTLS configures TLS to every shadow backend that doesn't set
	// its own, like a route's backend_tls.
	BackendTLS BackendTLSConfig `yaml:"backend_tls,omitempty"`

	// SamplePercent is the share of eligible requests mirrored, 0 to
	// 100. Defaults to 100.
	SamplePercent *float64 `yaml:"sample_percent,omitempty"`

	// Methods are the request methods mirrored. Defaults to the safe
	// ones: GET, HEAD, and OPTIONS.
	Methods []string `yaml:"methods,omitempty"`

	// AllowUnsafeMethods must be true for Methods to list anything but
	// GET, HEAD, OPTIONS, and TRACE. Mirroring POST, PUT, PATCH, or
	// DELETE replays writes on the shadow backend: orders placed twice,
	// emails sent twice, rows deleted from a shared database. A loud
	// warning is logged at startup and on every reload while it's on.
	AllowUnsafeMethods bool `yaml:"allow_unsafe_methods,omitempty"`

	// MaxConcurrent caps the mirrored requests in flight on the route
	// (the size of its worker pool), and QueueSize how many more may wait
	// for a worker. A mirrored request that finds the queue full is
	// dropped and counted; the client's request never waits for room.
	// Default to 4 and 64.
	MaxConcurrent int `yaml:"max_concurrent,omitempty"`
	QueueSize     int `yaml:"queue_size,omitempty"`

	// Timeout bounds each mirrored request, from sending it to reading
	// its response. It's the mirror's own: the client's request, its
	// deadline, and its cancellation play no part. Defaults to 5s.
	Timeout Duration `yaml:"timeout,omitempty"`

	// MaxBodyBytes is the largest request body mirrored; a request with a
	// bigger one isn't mirrored at all. Defaults to 1 MiB.
	MaxBodyBytes int64 `yaml:"max_body_bytes,omitempty"`

	// ExcludeHeaders are request headers never copied to the mirror,
	// besides the credentials stripped by default.
	ExcludeHeaders []string `yaml:"exclude_headers,omitempty"`

	// ForwardCredentials copies Authorization, cookies, the API key
	// header, and other credentials to the mirror. Defaults to false:
	// they're stripped, so a shadow backend never holds a client's
	// credentials.
	ForwardCredentials bool `yaml:"forward_credentials,omitempty"`

	// HostOverride, when set, is the Host header of mirrored requests,
	// for a shadow backend that routes on it. Empty sends the same Host
	// the primary backend gets.
	HostOverride string `yaml:"host_override,omitempty"`

	// Variants, on a route with a traffic_split, mirrors only requests
	// served by the variants listed. Empty mirrors requests whichever
	// variant served them.
	Variants []string `yaml:"variants,omitempty"`

	// CircuitBreaker is the shadow backends' own circuit breaker, one per
	// shadow backend: a broken shadow backend stops getting mirrored
	// requests for open_duration, then gets a trial one. It shares
	// nothing with the route's breakers. Enabled by default, with a
	// failure_threshold of 5 and an open_duration of 30s.
	CircuitBreaker RouteCircuitBreaker `yaml:"circuit_breaker,omitempty"`
}

// MirrorEnabled reports whether the route mirrors requests.
func (r Route) MirrorEnabled() bool {
	return r.Mirror != nil && r.Mirror.Enabled
}

// EffectiveSamplePercent returns SamplePercent, applying its default.
func (m RouteMirror) EffectiveSamplePercent() float64 {
	if m.SamplePercent == nil {
		return DefaultMirrorSamplePercent
	}
	return *m.SamplePercent
}

// EffectiveMethods returns Methods, applying its default.
func (m RouteMirror) EffectiveMethods() []string {
	if len(m.Methods) == 0 {
		return DefaultMirrorMethods
	}
	return m.Methods
}

// MirrorsMethod reports whether requests with method are mirrored.
func (m RouteMirror) MirrorsMethod(method string) bool {
	for _, x := range m.EffectiveMethods() {
		if x == method {
			return true
		}
	}
	return false
}

// UnsafeMethods returns the methods mirrored that aren't safe (see
// AllowUnsafeMethods), in the order listed.
func (m RouteMirror) UnsafeMethods() []string {
	var out []string
	for _, x := range m.EffectiveMethods() {
		if !safeMirrorMethods[x] {
			out = append(out, x)
		}
	}
	return out
}

// EffectiveBackends returns the shadow backends with defaults applied: a
// weight of 1 when unset, and the mirror's backend_tls for those without
// their own.
func (m RouteMirror) EffectiveBackends() []BackendConfig {
	out := make([]BackendConfig, len(m.Backends))
	for i, b := range m.Backends {
		out[i] = b
		if out[i].Weight == 0 {
			out[i].Weight = 1
		}
		if out[i].BackendTLS == nil {
			bt := m.BackendTLS
			out[i].BackendTLS = &bt
		}
	}
	return out
}

// EffectiveLBStrategy returns LBStrategy, defaulting to round_robin.
func (m RouteMirror) EffectiveLBStrategy() string {
	if m.LBStrategy == "" {
		return LBRoundRobin
	}
	return m.LBStrategy
}

func (c *Config) applyMirrorDefaults() {
	for i := range c.Routes {
		if m := c.Routes[i].Mirror; m != nil {
			m.applyDefaults()
		}
	}
}

func (m *RouteMirror) applyDefaults() {
	if m.SamplePercent == nil {
		p := DefaultMirrorSamplePercent
		m.SamplePercent = &p
	}
	if len(m.Methods) == 0 {
		m.Methods = append([]string(nil), DefaultMirrorMethods...)
	}
	if m.MaxConcurrent == 0 {
		m.MaxConcurrent = DefaultMirrorMaxConcurrent
	}
	if m.QueueSize == 0 {
		m.QueueSize = DefaultMirrorQueueSize
	}
	if m.Timeout.Duration == 0 {
		m.Timeout.Duration = DefaultMirrorTimeout
	}
	if m.MaxBodyBytes == 0 {
		m.MaxBodyBytes = DefaultMirrorMaxBodyBytes
	}
	if m.LBStrategy == "" {
		m.LBStrategy = LBRoundRobin
	}

	cb := &m.CircuitBreaker
	if cb.Enabled == nil {
		enabled := true
		cb.Enabled = &enabled
	}
	if cb.FailureThreshold == 0 {
		cb.FailureThreshold = DefaultMirrorBreakerFailures
	}
	if cb.OpenDuration.Duration == 0 {
		cb.OpenDuration.Duration = DefaultMirrorBreakerOpenDuration
	}
	if cb.HalfOpenMaxRequests == 0 {
		cb.HalfOpenMaxRequests = 1
	}
	if cb.HalfOpenSuccessesToClose == 0 {
		cb.HalfOpenSuccessesToClose = 1
	}
	if cb.HalfOpenFailuresToReopen == 0 {
		cb.HalfOpenFailuresToReopen = 1
	}
}

func (c *Config) validateMirrors() error {
	for i, rt := range c.Routes {
		m := rt.Mirror
		if m == nil {
			continue
		}
		where := fmt.Sprintf("routes[%d].mirror", i)
		if rt.GRPCEnabled() && m.Enabled {
			return fmt.Errorf("%s does not apply to gRPC routes: gRPC calls, streaming ones above all, are never mirrored; remove it or grpc.enabled", where)
		}
		if err := m.validate(where, rt); err != nil {
			return err
		}
	}
	return nil
}

func (m *RouteMirror) validate(where string, rt Route) error {
	if m.Enabled && len(m.Backends) == 0 {
		return fmt.Errorf("%s.backends: at least one shadow backend is required when mirroring is enabled", where)
	}
	if len(m.Backends) > maxMirrorBackends {
		return fmt.Errorf("%s.backends: at most %d shadow backends", where, maxMirrorBackends)
	}
	primary := map[string]bool{}
	for _, b := range rt.EffectiveBackends() {
		primary[strings.TrimSuffix(b.Target, "/")] = true
	}
	if rt.TrafficSplit != nil {
		for j := range rt.TrafficSplit.Variants {
			for _, b := range rt.VariantRoute(j).EffectiveBackends() {
				primary[strings.TrimSuffix(b.Target, "/")] = true
			}
		}
	}
	seen := map[string]bool{}
	for j, b := range m.EffectiveBackends() {
		bw := fmt.Sprintf("%s.backends[%d]", where, j)
		u, err := url.Parse(b.Target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%s: target %q must be an http:// or https:// URL with a host", bw, b.Target)
		}
		if m.Backends[j].Weight < 0 {
			return fmt.Errorf("%s: weight must be >= 0", bw)
		}
		if seen[b.Target] {
			return fmt.Errorf("%s: target %q is listed twice", bw, b.Target)
		}
		seen[b.Target] = true
		if primary[strings.TrimSuffix(b.Target, "/")] {
			return fmt.Errorf("%s: target %q is one of the route's own backends; a shadow backend must be a separate service", bw, b.Target)
		}
		if err := b.BackendTLS.validate(b.Target); err != nil {
			return fmt.Errorf("%s: %w", bw, err)
		}
	}
	switch m.EffectiveLBStrategy() {
	case LBRoundRobin, LBLeastConnections, LBWeightedRoundRobin, LBRandom, LBIPHash:
	default:
		return fmt.Errorf("%s.lb_strategy must be one of round_robin, least_connections, weighted_round_robin, random, ip_hash, got %q", where, m.LBStrategy)
	}

	if p := m.EffectiveSamplePercent(); p < 0 || p > 100 {
		return fmt.Errorf("%s.sample_percent must be between 0 and 100, got %g", where, p)
	}
	seenMethods := map[string]bool{}
	for j, method := range m.EffectiveMethods() {
		if method == "" || method != strings.ToUpper(method) || !validHeaderName(method) {
			return fmt.Errorf("%s.methods[%d]: %q must be an upper-case HTTP method", where, j, method)
		}
		if method == "CONNECT" {
			return fmt.Errorf("%s.methods[%d]: CONNECT is never mirrored", where, j)
		}
		if seenMethods[method] {
			return fmt.Errorf("%s.methods[%d]: %s is listed twice", where, j, method)
		}
		seenMethods[method] = true
	}
	if unsafe := m.UnsafeMethods(); len(unsafe) > 0 && !m.AllowUnsafeMethods {
		return fmt.Errorf("%s.methods lists %s, which can change state: mirroring it replays writes on the shadow backend. Set allow_unsafe_methods: true to do it anyway", where, strings.Join(unsafe, ", "))
	}
	if m.MaxConcurrent < 1 || m.MaxConcurrent > maxMirrorConcurrent {
		return fmt.Errorf("%s.max_concurrent must be between 1 and %d", where, maxMirrorConcurrent)
	}
	if m.QueueSize < 1 || m.QueueSize > maxMirrorQueueSize {
		return fmt.Errorf("%s.queue_size must be between 1 and %d", where, maxMirrorQueueSize)
	}
	if m.Timeout.Duration <= 0 || m.Timeout.Duration > maxMirrorTimeout {
		return fmt.Errorf("%s.timeout must be > 0 and at most %s", where, maxMirrorTimeout)
	}
	if m.MaxBodyBytes < 0 || m.MaxBodyBytes > maxMirrorBodyBytes {
		return fmt.Errorf("%s.max_body_bytes must be between 0 and %d", where, maxMirrorBodyBytes)
	}
	for j, h := range m.ExcludeHeaders {
		if !validHeaderName(h) {
			return fmt.Errorf("%s.exclude_headers[%d]: %q is not a valid header name", where, j, h)
		}
	}
	if h := m.HostOverride; h != "" {
		if len(h) > maxMirrorHostOverride || strings.ContainsAny(h, "/?#@ \t") {
			return fmt.Errorf("%s.host_override %q must be a bare host[:port], without a scheme or path", where, h)
		}
		if _, err := url.Parse("http://" + h); err != nil {
			return fmt.Errorf("%s.host_override %q is not a valid host", where, h)
		}
	}
	if len(m.Variants) > 0 {
		if rt.TrafficSplit == nil {
			return fmt.Errorf("%s.variants only applies to a route with a traffic_split", where)
		}
		names := map[string]bool{}
		for _, v := range rt.TrafficSplit.Variants {
			names[v.Name] = true
		}
		for j, v := range m.Variants {
			if !names[v] {
				return fmt.Errorf("%s.variants[%d]: the route's traffic_split has no variant %q", where, j, v)
			}
		}
	}

	cb := m.CircuitBreaker
	if cb.FailureThreshold < 0 || cb.OpenDuration.Duration < 0 || cb.HalfOpenMaxRequests < 0 ||
		cb.HalfOpenSuccessesToClose < 0 || cb.HalfOpenFailuresToReopen < 0 {
		return fmt.Errorf("%s.circuit_breaker values must be >= 0", where)
	}
	return nil
}
