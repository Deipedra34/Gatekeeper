package config

import (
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
