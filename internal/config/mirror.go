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

// Mirror compare body modes, for MirrorCompare.Body.
const (
	MirrorCompareBodyNone  = "none"
	MirrorCompareBodyExact = "exact"
	MirrorCompareBodyJSON  = "json"
)

// Mirror compare defaults and bounds.
const (
	DefaultMirrorCompareMaxBodyBytes = 64 << 10 // 64 KiB
	DefaultMirrorDiffBufferSize      = 50

	maxMirrorCompareBodyBytes = 1 << 20 // 1 MiB
	maxMirrorDiffBufferSize   = 1000
	maxMirrorCompareHeaders   = 32
	maxMirrorIgnoreFields     = 64
)

// Mirror auto_disable defaults.
const (
	DefaultMirrorAutoDisableErrorRate   = 50.0
	DefaultMirrorAutoDisableDropRate    = 50.0
	DefaultMirrorAutoDisableMinRequests = 20
	DefaultMirrorAutoDisableWindow      = time.Minute
	DefaultMirrorAutoDisableCooldown    = 5 * time.Minute
)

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

	// Discovery, if set, takes the shadow backends from a service
	// registry, with Backends as static fallback.
	Discovery *DiscoveryConfig `yaml:"discovery,omitempty"`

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

	// Compare compares each mirrored response with the primary's and
	// counts and records the differences. Nil (the default) doesn't read
	// mirrored responses beyond their status.
	Compare *MirrorCompare `yaml:"compare,omitempty"`

	// AutoDisable pauses the route's mirroring for a while when too many
	// mirrored requests fail or are dropped. Nil (the default) never
	// pauses it; the circuit breaker still protects each shadow backend.
	AutoDisable *MirrorAutoDisable `yaml:"auto_disable,omitempty"`

	// CircuitBreaker is the shadow backends' own circuit breaker, one per
	// shadow backend: a broken shadow backend stops getting mirrored
	// requests for open_duration, then gets a trial one. It shares
	// nothing with the route's breakers. Enabled by default, with a
	// failure_threshold of 5 and an open_duration of 30s.
	CircuitBreaker RouteCircuitBreaker `yaml:"circuit_breaker,omitempty"`
}

// MirrorCompare configures the comparison of mirrored responses with
// the primary backend's. Only what's needed to tell them apart is kept:
// mismatches are recorded with header names, redacted values, body sizes
// and hashes, and the paths of differing JSON fields — never a body.
type MirrorCompare struct {
	// Enabled turns comparison on. Defaults to false.
	Enabled bool `yaml:"enabled"`

	// Status compares status codes. Defaults to true.
	Status *bool `yaml:"status,omitempty"`

	// Headers lists the response headers compared, by name. Empty
	// compares none.
	Headers []string `yaml:"headers,omitempty"`

	// Body is how bodies are compared: "exact" (byte for byte, the
	// default), "json" (as JSON values, so key order and whitespace don't
	// matter, without ignore_fields), or "none".
	Body string `yaml:"body,omitempty"`

	// IgnoreFields are JSON fields left out of a json comparison, such as
	// timestamps and generated IDs. A bare name ("updated_at") is ignored
	// at any depth; a dotted path ("data.id") only there, from the root,
	// with "*" matching any key or array index ("items.*.id").
	IgnoreFields []string `yaml:"ignore_fields,omitempty"`

	// MaxBodyBytes is how much of each body is kept for comparing; bodies
	// longer than that aren't compared, and count as skipped. Defaults to
	// 64 KiB, at most 1 MiB.
	MaxBodyBytes int64 `yaml:"max_body_bytes,omitempty"`

	// LatencyThreshold, when set, counts a mirrored response that took
	// this much longer, or shorter, than the primary's as a mismatch.
	// 0 (the default) only records the difference.
	LatencyThreshold Duration `yaml:"latency_threshold,omitempty"`

	// DiffBufferSize is how many recent mismatches are kept for
	// GET /admin/v1/mirror/{route}/diffs. Defaults to 50, at most 1000.
	DiffBufferSize int `yaml:"diff_buffer_size,omitempty"`

	// LogMismatches logs a redacted one-line summary of each mismatch,
	// rate limited. Defaults to true.
	LogMismatches *bool `yaml:"log_mismatches,omitempty"`
}

// MirrorAutoDisable pauses a route's mirroring when, over one window,
// the share of mirrored requests that failed or timed out, or the share
// dropped because the queue was full, reaches its threshold. Mirroring
// resumes by itself after the cooldown. A pause is logged, and shown in
// gatekeeper_mirror_auto_disabled.
type MirrorAutoDisable struct {
	// Enabled turns the guard on. Defaults to false.
	Enabled bool `yaml:"enabled"`

	// ErrorRatePercent is the share of mirrored requests sent in a window
	// that failed (an error, a timeout, or a 5xx) that pauses mirroring.
	// Defaults to 50.
	ErrorRatePercent float64 `yaml:"error_rate_percent,omitempty"`

	// DropRatePercent is the share of requests chosen for mirroring in a
	// window that were dropped because the queue was full that pauses
	// mirroring. Defaults to 50.
	DropRatePercent float64 `yaml:"drop_rate_percent,omitempty"`

	// MinRequests is how many requests a window needs before the rates
	// are judged, so a couple of early failures can't pause mirroring.
	// Defaults to 20.
	MinRequests int `yaml:"min_requests,omitempty"`

	// Window is how long rates are measured over. Defaults to 1m.
	Window Duration `yaml:"window,omitempty"`

	// Cooldown is how long mirroring stays paused. Defaults to 5m.
	Cooldown Duration `yaml:"cooldown,omitempty"`
}

// AutoDisableEnabled reports whether the auto_disable guard is on.
func (m RouteMirror) AutoDisableEnabled() bool {
	return m.AutoDisable != nil && m.AutoDisable.Enabled
}

func (a *MirrorAutoDisable) applyDefaults() {
	if a.ErrorRatePercent == 0 {
		a.ErrorRatePercent = DefaultMirrorAutoDisableErrorRate
	}
	if a.DropRatePercent == 0 {
		a.DropRatePercent = DefaultMirrorAutoDisableDropRate
	}
	if a.MinRequests == 0 {
		a.MinRequests = DefaultMirrorAutoDisableMinRequests
	}
	if a.Window.Duration == 0 {
		a.Window.Duration = DefaultMirrorAutoDisableWindow
	}
	if a.Cooldown.Duration == 0 {
		a.Cooldown.Duration = DefaultMirrorAutoDisableCooldown
	}
}

func (a *MirrorAutoDisable) validate(where string) error {
	if a.ErrorRatePercent <= 0 || a.ErrorRatePercent > 100 {
		return fmt.Errorf("%s.error_rate_percent must be > 0 and at most 100", where)
	}
	if a.DropRatePercent <= 0 || a.DropRatePercent > 100 {
		return fmt.Errorf("%s.drop_rate_percent must be > 0 and at most 100", where)
	}
	if a.MinRequests < 1 {
		return fmt.Errorf("%s.min_requests must be >= 1", where)
	}
	if a.Window.Duration <= 0 {
		return fmt.Errorf("%s.window must be > 0", where)
	}
	if a.Cooldown.Duration <= 0 {
		return fmt.Errorf("%s.cooldown must be > 0", where)
	}
	return nil
}

// CompareStatus reports whether status codes are compared.
func (c MirrorCompare) CompareStatus() bool { return c.Status == nil || *c.Status }

// ShouldLogMismatches reports whether mismatches are logged.
func (c MirrorCompare) ShouldLogMismatches() bool {
	return c.LogMismatches == nil || *c.LogMismatches
}

// EffectiveBody returns Body, defaulting to exact.
func (c MirrorCompare) EffectiveBody() string {
	if c.Body == "" {
		return MirrorCompareBodyExact
	}
	return c.Body
}

// CompareEnabled reports whether mirrored responses are compared.
func (m RouteMirror) CompareEnabled() bool {
	return m.Compare != nil && m.Compare.Enabled
}

func (c *MirrorCompare) applyDefaults() {
	if c.Status == nil {
		t := true
		c.Status = &t
	}
	if c.Body == "" {
		c.Body = MirrorCompareBodyExact
	}
	if c.MaxBodyBytes == 0 {
		c.MaxBodyBytes = DefaultMirrorCompareMaxBodyBytes
	}
	if c.DiffBufferSize == 0 {
		c.DiffBufferSize = DefaultMirrorDiffBufferSize
	}
	if c.LogMismatches == nil {
		t := true
		c.LogMismatches = &t
	}
}

func (c *MirrorCompare) validate(where string) error {
	switch c.EffectiveBody() {
	case MirrorCompareBodyNone, MirrorCompareBodyExact, MirrorCompareBodyJSON:
	default:
		return fmt.Errorf("%s.body must be none, exact, or json, got %q", where, c.Body)
	}
	if len(c.IgnoreFields) > 0 && c.EffectiveBody() != MirrorCompareBodyJSON {
		return fmt.Errorf("%s.ignore_fields only applies to body: json", where)
	}
	if len(c.IgnoreFields) > maxMirrorIgnoreFields {
		return fmt.Errorf("%s.ignore_fields: at most %d", where, maxMirrorIgnoreFields)
	}
	for j, f := range c.IgnoreFields {
		if f == "" || strings.HasPrefix(f, ".") || strings.HasSuffix(f, ".") || strings.Contains(f, "..") {
			return fmt.Errorf("%s.ignore_fields[%d]: %q must be a field name or a dotted path such as data.id", where, j, f)
		}
	}
	if len(c.Headers) > maxMirrorCompareHeaders {
		return fmt.Errorf("%s.headers: at most %d", where, maxMirrorCompareHeaders)
	}
	for j, h := range c.Headers {
		if !validHeaderName(h) {
			return fmt.Errorf("%s.headers[%d]: %q is not a valid header name", where, j, h)
		}
	}
	if c.MaxBodyBytes < 0 || c.MaxBodyBytes > maxMirrorCompareBodyBytes {
		return fmt.Errorf("%s.max_body_bytes must be between 0 and %d", where, maxMirrorCompareBodyBytes)
	}
	if c.LatencyThreshold.Duration < 0 {
		return fmt.Errorf("%s.latency_threshold must be >= 0", where)
	}
	if c.DiffBufferSize < 1 || c.DiffBufferSize > maxMirrorDiffBufferSize {
		return fmt.Errorf("%s.diff_buffer_size must be between 1 and %d", where, maxMirrorDiffBufferSize)
	}
	return nil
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
	if m.Compare != nil {
		m.Compare.applyDefaults()
	}
	if m.AutoDisable != nil {
		m.AutoDisable.applyDefaults()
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
	if m.Discovery != nil {
		if err := m.Discovery.validate(where+".discovery", m.BackendTLS.Enabled); err != nil {
			return err
		}
	}
	if m.Enabled && len(m.Backends) == 0 && m.Discovery == nil {
		return fmt.Errorf("%s.backends: at least one shadow backend (or discovery) is required when mirroring is enabled", where)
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

	if m.Compare != nil {
		if err := m.Compare.validate(where + ".compare"); err != nil {
			return err
		}
	}

	if m.AutoDisable != nil {
		if err := m.AutoDisable.validate(where + ".auto_disable"); err != nil {
			return err
		}
	}

	cb := m.CircuitBreaker
	if cb.FailureThreshold < 0 || cb.OpenDuration.Duration < 0 || cb.HalfOpenMaxRequests < 0 ||
		cb.HalfOpenSuccessesToClose < 0 || cb.HalfOpenFailuresToReopen < 0 {
		return fmt.Errorf("%s.circuit_breaker values must be >= 0", where)
	}
	return nil
}
