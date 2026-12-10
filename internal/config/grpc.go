package config

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Defaults for a route's grpc section.
const (
	// DefaultGRPCMaxMessageBytes is grpc-go's default receive limit.
	DefaultGRPCMaxMessageBytes = 4 << 20
	// DefaultGRPCStreamIdleTimeout ends a call no message has crossed, in
	// either direction, for this long.
	DefaultGRPCStreamIdleTimeout = 5 * time.Minute
	// DefaultGRPCMaxStreamDuration caps how long any one call may last.
	DefaultGRPCMaxStreamDuration = time.Hour

	// maxGRPCMessageBytes bounds max_message_bytes: the gateway never
	// buffers a whole message, but a limit this large is almost always a
	// typo.
	maxGRPCMessageBytes = 1 << 30
)

// RouteGRPC turns a route into a gRPC route: calls (HTTP/2 requests with
// content-type application/grpc) are relayed to its backends as opaque
// length-prefixed messages, without the .proto files, keeping metadata,
// trailers, status, and deadlines intact. A route without the section,
// or with enabled: false, is proxied exactly as before.
//
// Response caching, request and response transformations, and OpenAPI
// validation never apply to gRPC calls.
type RouteGRPC struct {
	// Enabled switches the route to gRPC. Defaults to false.
	Enabled bool `yaml:"enabled"`

	// Match routes calls by service and method name, as an alternative
	// (or in addition) to path_prefix and host. A gRPC call is matched
	// against every route's rules first: an exact method beats a whole
	// service, which beats a prefix, and a longer prefix beats a shorter
	// one.
	Match []GRPCMatch `yaml:"match"`

	// BackendH2C allows http:// targets, reached over cleartext HTTP/2
	// (h2c with prior knowledge). Without it every target must be
	// https://, using the route's backend_tls settings (or the system
	// trust store).
	BackendH2C bool `yaml:"backend_h2c"`

	// MaxMessageBytes caps the size of any one message, in either
	// direction. A larger one ends the call with RESOURCE_EXHAUSTED.
	// Defaults to 4 MiB.
	MaxMessageBytes int `yaml:"max_message_bytes"`

	// Timeout is a deadline the gateway sets on every call of the route,
	// on top of any the client sent (the earlier one wins). 0, the
	// default, leaves it to the client and max_stream_duration.
	// proxy.timeout does not apply to gRPC calls.
	Timeout Duration `yaml:"timeout"`

	// MaxStreamDuration caps how long any call may last. Defaults to 1h.
	MaxStreamDuration Duration `yaml:"max_stream_duration"`

	// StreamIdleTimeout ends a call no message has crossed, in either
	// direction, for this long. Defaults to 5m.
	StreamIdleTimeout Duration `yaml:"stream_idle_timeout"`

	// MaxConcurrentStreams caps the calls open on the route at once, and
	// MaxConcurrentStreamsPerClient those of one client (identified as
	// the rate limiter identifies it). Every call is an HTTP/2 stream,
	// unary ones included. Calls over either cap get RESOURCE_EXHAUSTED.
	// 0, the default, means no cap.
	MaxConcurrentStreams          int `yaml:"max_concurrent_streams"`
	MaxConcurrentStreamsPerClient int `yaml:"max_concurrent_streams_per_client"`

	// StreamMessageRate limits the messages a client may send per second
	// on any one call. A call that goes over it ends with
	// RESOURCE_EXHAUSTED. Nil, the default, means no limit.
	StreamMessageRate *MessageRate `yaml:"stream_message_rate,omitempty"`

	// AllowReflection lets gRPC server reflection calls through to the
	// backends. Off by default, since reflection describes every service
	// the backend has; blocked calls get UNIMPLEMENTED, as from a server
	// without reflection. A route that allows it also receives reflection
	// calls its match rules don't name.
	AllowReflection bool `yaml:"allow_reflection"`

	// Methods overrides the route's settings for one method or service.
	// An entry for a method beats one for its service.
	Methods []GRPCMethod `yaml:"methods"`
}

// GRPCMethod overrides a gRPC route's settings for the calls of one
// method (Method) or of every method of one service (Service); exactly
// one of the two is set. Unset fields keep the route's settings.
type GRPCMethod struct {
	Service string `yaml:"service"`
	Method  string `yaml:"method"`

	// Timeout replaces the route's grpc.timeout for these calls.
	Timeout Duration `yaml:"timeout"`

	// RateLimit replaces the client's tier limit for these calls: each
	// call costs one token from a bucket of this size kept per client
	// and per entry, instead of from the client's tier bucket.
	RateLimit *TierLimit `yaml:"rate_limit,omitempty"`

	// RetryOnUnavailable retries a call that failed with UNAVAILABLE
	// before the backend sent any response, on another backend, under
	// proxy.retry's attempts and backoff. Only for unary methods whose
	// calls are safe to repeat: the gateway buffers the request message
	// to replay it. Calls that turn out to send more than one message
	// are never retried. Defaults to false.
	RetryOnUnavailable bool `yaml:"retry_on_unavailable"`

	// MaxMessageBytes replaces grpc.max_message_bytes.
	MaxMessageBytes int `yaml:"max_message_bytes"`

	// StreamMessageRate replaces grpc.stream_message_rate.
	StreamMessageRate *MessageRate `yaml:"stream_message_rate,omitempty"`
}

// Selector is the method path or service name the entry applies to.
func (m GRPCMethod) Selector() string {
	if m.Method != "" {
		return m.Method
	}
	return m.Service
}

// GRPCMatch is one routing rule: exactly one of Service, Method, and
// Prefix.
type GRPCMatch struct {
	// Service matches every method of one service, by its full name:
	// "echo.v1.Echo".
	Service string `yaml:"service"`
	// Method matches one method, by its full path: "/echo.v1.Echo/Say".
	Method string `yaml:"method"`
	// Prefix matches every method whose full path starts with it:
	// "/echo.v1." (a whole package) or "/echo.v1.Echo/Get".
	Prefix string `yaml:"prefix"`
}

// MessageRate is a token bucket over messages.
type MessageRate struct {
	MessagesPerSecond float64 `yaml:"messages_per_second"`
	Burst             int     `yaml:"burst"`
}

// Selector renders the rule as written: the service name, the method
// path, or the prefix followed by "*".
func (m GRPCMatch) Selector() string {
	switch {
	case m.Method != "":
		return m.Method
	case m.Service != "":
		return m.Service
	default:
		return m.Prefix + "*"
	}
}

// GRPCEnabled reports whether the route proxies gRPC.
func (r Route) GRPCEnabled() bool { return r.GRPC != nil && r.GRPC.Enabled }

// grpcLabel names a gRPC route that has neither path_prefix nor host:
// "grpc:" and its match rules.
func (r Route) grpcLabel() string {
	sel := make([]string, len(r.GRPC.Match))
	for i, m := range r.GRPC.Match {
		sel[i] = m.Selector()
	}
	return "grpc:" + strings.Join(sel, ",")
}

// EffectiveMaxMessageBytes applies the 4 MiB default.
func (g RouteGRPC) EffectiveMaxMessageBytes() int {
	if g.MaxMessageBytes <= 0 {
		return DefaultGRPCMaxMessageBytes
	}
	return g.MaxMessageBytes
}

// EffectiveStreamIdleTimeout applies the 5m default.
func (g RouteGRPC) EffectiveStreamIdleTimeout() time.Duration {
	if g.StreamIdleTimeout.Duration <= 0 {
		return DefaultGRPCStreamIdleTimeout
	}
	return g.StreamIdleTimeout.Duration
}

// EffectiveMaxStreamDuration applies the 1h default.
func (g RouteGRPC) EffectiveMaxStreamDuration() time.Duration {
	if g.MaxStreamDuration.Duration <= 0 {
		return DefaultGRPCMaxStreamDuration
	}
	return g.MaxStreamDuration.Duration
}

func (g *RouteGRPC) applyDefaults() {
	if g.MaxMessageBytes == 0 {
		g.MaxMessageBytes = DefaultGRPCMaxMessageBytes
	}
	if g.StreamIdleTimeout.Duration == 0 {
		g.StreamIdleTimeout.Duration = DefaultGRPCStreamIdleTimeout
	}
	if g.MaxStreamDuration.Duration == 0 {
		g.MaxStreamDuration.Duration = DefaultGRPCMaxStreamDuration
	}
}

func (c *Config) applyGRPCDefaults() {
	for i := range c.Routes {
		if g := c.Routes[i].GRPC; g != nil {
			g.applyDefaults()
		}
	}
}

// validateGRPC checks the route's grpc section, if it is enabled.
func (r Route) validateGRPC() error {
	if r.HealthCheck.Type == HealthCheckGRPC && !r.GRPCEnabled() {
		return fmt.Errorf("health_check.type grpc needs grpc.enabled: true")
	}
	if !r.GRPCEnabled() {
		return nil
	}
	g := r.GRPC
	seen := map[string]bool{}
	for j, m := range g.Match {
		if err := m.validate(); err != nil {
			return fmt.Errorf("grpc.match[%d]: %w", j, err)
		}
		if seen[m.Selector()] {
			return fmt.Errorf("grpc.match[%d]: %s is listed twice", j, m.Selector())
		}
		seen[m.Selector()] = true
	}
	switch {
	case r.Validation != nil:
		return fmt.Errorf("validation does not apply to gRPC routes; remove it or grpc.enabled")
	case !r.Transform.IsZero():
		return fmt.Errorf("transform does not apply to gRPC routes; remove it or grpc.enabled")
	case g.MaxMessageBytes < 0 || g.MaxMessageBytes > maxGRPCMessageBytes:
		return fmt.Errorf("grpc.max_message_bytes must be between 1 and %d", maxGRPCMessageBytes)
	case g.Timeout.Duration < 0 || g.MaxStreamDuration.Duration < 0 || g.StreamIdleTimeout.Duration < 0:
		return fmt.Errorf("grpc.timeout, grpc.max_stream_duration, and grpc.stream_idle_timeout must be >= 0")
	case g.MaxConcurrentStreams < 0 || g.MaxConcurrentStreamsPerClient < 0:
		return fmt.Errorf("grpc.max_concurrent_streams and grpc.max_concurrent_streams_per_client must be >= 0")
	}
	if err := g.StreamMessageRate.validate("grpc.stream_message_rate"); err != nil {
		return err
	}
	seenMethods := map[string]bool{}
	for j, m := range g.Methods {
		where := fmt.Sprintf("grpc.methods[%d]", j)
		if err := m.validate(where); err != nil {
			return err
		}
		if seenMethods[m.Selector()] {
			return fmt.Errorf("%s: %s is listed twice", where, m.Selector())
		}
		seenMethods[m.Selector()] = true
	}
	return r.validateGRPCTargets()
}

func (m GRPCMethod) validate(where string) error {
	switch {
	case (m.Service == "") == (m.Method == ""):
		return fmt.Errorf("%s: set exactly one of service and method", where)
	case m.Service != "":
		if err := validServiceName(m.Service); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
	default:
		if err := validMethodPath(m.Method); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
	}
	switch {
	case m.Timeout.Duration < 0:
		return fmt.Errorf("%s.timeout must be >= 0", where)
	case m.MaxMessageBytes < 0 || m.MaxMessageBytes > maxGRPCMessageBytes:
		return fmt.Errorf("%s.max_message_bytes must be between 1 and %d", where, maxGRPCMessageBytes)
	case m.RateLimit != nil && (m.RateLimit.RequestsPerSecond <= 0 || m.RateLimit.Burst <= 0):
		return fmt.Errorf("%s.rate_limit.requests_per_second and burst must be > 0", where)
	}
	return m.StreamMessageRate.validate(where + ".stream_message_rate")
}

// validateGRPCTargets checks every backend's scheme: https://, or http://
// with backend_h2c.
func (r Route) validateGRPCTargets() error {
	routes := []Route{r}
	if r.TrafficSplit != nil {
		routes = routes[:0]
		for i := range r.TrafficSplit.Variants {
			routes = append(routes, r.VariantRoute(i))
		}
	}
	for _, vr := range routes {
		for _, b := range vr.EffectiveBackends() {
			u, err := url.Parse(b.Target)
			if err != nil {
				continue // reported by validateBackends
			}
			if u.Scheme == "http" && !r.GRPC.BackendH2C {
				return fmt.Errorf("gRPC target %q is plain http://: set grpc.backend_h2c: true to reach it over cleartext HTTP/2, or use https://", b.Target)
			}
		}
	}
	return nil
}

func (m GRPCMatch) validate() error {
	set := 0
	for _, s := range []string{m.Service, m.Method, m.Prefix} {
		if s != "" {
			set++
		}
	}
	if set != 1 {
		return fmt.Errorf("set exactly one of service, method, and prefix")
	}
	switch {
	case m.Service != "":
		return validServiceName(m.Service)
	case m.Method != "":
		return validMethodPath(m.Method)
	default:
		if !strings.HasPrefix(m.Prefix, "/") || strings.ContainsAny(m.Prefix, " \t") || m.Prefix == "/" {
			return fmt.Errorf("prefix %q must start with / and name at least part of a service (\"/echo.v1.\")", m.Prefix)
		}
		return nil
	}
}

// validServiceName checks a fully qualified service name: "pkg.Service".
func validServiceName(s string) error {
	if s == "" || strings.ContainsAny(s, "/ \t") {
		return fmt.Errorf("service %q must be a fully qualified service name such as echo.v1.Echo", s)
	}
	return nil
}

// validMethodPath checks a method's full path: "/pkg.Service/Method".
func validMethodPath(s string) error {
	svc, method, ok := strings.Cut(strings.TrimPrefix(s, "/"), "/")
	if !strings.HasPrefix(s, "/") || !ok || svc == "" || method == "" || strings.ContainsAny(method, "/ \t") ||
		validServiceName(svc) != nil {
		return fmt.Errorf("method %q must be a full method path such as /echo.v1.Echo/Say", s)
	}
	return nil
}

func (m *MessageRate) validate(where string) error {
	if m == nil {
		return nil
	}
	if m.MessagesPerSecond <= 0 || m.Burst <= 0 {
		return fmt.Errorf("%s.messages_per_second and burst must be > 0", where)
	}
	return nil
}
