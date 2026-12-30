// Package config loads and validates Gatekeeper's startup configuration
// from a YAML file: backend routes, rate-limit rules, client tiers, and
// the middleware/storage settings that wire everything together.
package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration wraps time.Duration so config values can be written as human
// strings ("5s", "500ms") instead of raw nanosecond integers.
type Duration struct {
	time.Duration
}

// MarshalYAML implements yaml.Marshaler, writing the same "5s" form
// UnmarshalYAML reads.
func (d Duration) MarshalYAML() (any, error) {
	return d.String(), nil
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = parsed
	return nil
}

// Config is the root of the configuration file.
type Config struct {
	Server    ServerConfig    `yaml:"server"`
	Storage   StorageConfig   `yaml:"storage"`
	RateLimit RateLimitConfig `yaml:"rate_limit"`
	Auth      AuthConfig      `yaml:"auth"`
	CORS      CORSConfig      `yaml:"cors"`
	Routes    []Route         `yaml:"routes"`
	Metrics   MetricsConfig   `yaml:"metrics"`
	Proxy     ProxyConfig     `yaml:"proxy"`
	TLS       TLSConfig       `yaml:"tls"`
	Tracing   TracingConfig   `yaml:"tracing"`
	Admin     AdminConfig     `yaml:"admin"`
	Transform TransformConfig `yaml:"transform"`

	// AccessControl holds the IP allow/deny lists, trusted proxies, and
	// auto-ban settings. Nil (the section left out) means none of it.
	AccessControl *AccessControlConfig `yaml:"access_control,omitempty"`

	// FaultInjection is the global kill switch and safety settings for
	// the routes' fault_injection sections. Left out, nothing is faulted.
	FaultInjection FaultInjectionConfig `yaml:"fault_injection"`

	// Quotas cap the total number of requests clients may make per
	// period. Left out, nothing is counted.
	Quotas QuotaConfig `yaml:"quotas"`

	// APIKeys adds managed API keys to auth.api_keys. Left out, only the
	// configured keys exist.
	APIKeys APIKeysConfig `yaml:"api_keys"`
}

// ServerConfig controls the HTTP listener Gatekeeper itself exposes.
type ServerConfig struct {
	ListenAddr   string   `yaml:"listen_addr"`
	ReadTimeout  Duration `yaml:"read_timeout"`
	WriteTimeout Duration `yaml:"write_timeout"`
	IdleTimeout  Duration `yaml:"idle_timeout"`

	// HTTP2 holds the listener's HTTP/2 limits.
	HTTP2 HTTP2Config `yaml:"http2"`
}

// StorageConfig selects and configures the rate-limit counter backend.
type StorageConfig struct {
	// Backend is "memory" or "redis". If "redis" is picked but the server
	// turns out to be unreachable — whether that's right at startup or
	// sometime later — Gatekeeper falls back to an in-memory store and
	// logs a warning instead of refusing to serve traffic.
	Backend string      `yaml:"backend"`
	Redis   RedisConfig `yaml:"redis"`
}

// RedisConfig holds go-redis client options.
type RedisConfig struct {
	Addr        string   `yaml:"addr"`
	Password    string   `yaml:"password"`
	DB          int      `yaml:"db"`
	DialTimeout Duration `yaml:"dial_timeout"`
}

// RateLimitConfig defines which algorithm to run, how clients are
// identified, and the limits available to each client tier.
type RateLimitConfig struct {
	// Algorithm is one of "token_bucket", "sliding_window_log", or
	// "fixed_window".
	Algorithm string `yaml:"algorithm"`

	// Scope determines how a request is attributed to a client:
	// "api_key", "ip", or "header".
	Scope string `yaml:"scope"`

	// HeaderName is the header to key on when Scope is "header".
	HeaderName string `yaml:"header_name"`

	// Tiers maps a tier name (e.g. "free", "premium") to the limit
	// applied to clients in that tier.
	Tiers map[string]TierLimit `yaml:"tiers"`

	// Clients maps a client identifier (API key, IP, or header value,
	// depending on Scope) to the tier it belongs to. Clients not listed
	// here fall back to the "default" tier.
	Clients map[string]string `yaml:"clients"`
}

// TierLimit is the rate/burst allowance for one client tier.
type TierLimit struct {
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	Burst             int64   `yaml:"burst"`
}

// Auth modes a route can require, set via Route.AuthMode.
const (
	// AuthModeAPIKey requires a valid API key in AuthConfig.Header. It is
	// the default, so configs written before JWT support existed keep
	// behaving exactly as they did.
	AuthModeAPIKey = "api_key"
	// AuthModeJWT requires a valid JWT in "Authorization: Bearer <token>".
	AuthModeJWT = "jwt"
	// AuthModeEither accepts a valid API key, a valid JWT, or a verified
	// client certificate — and, with auth.introspection.use_in_either, an
	// introspected token.
	AuthModeEither = "either"
	// AuthModeMTLS requires a client certificate verified against
	// tls.client_ca_file during the TLS handshake.
	AuthModeMTLS = "mtls"
)

// AuthConfig controls the authentication middleware. Enabled is the
// master switch: when it's false every request is let through regardless
// of any route's auth_mode, exactly as before JWT support existed.
type AuthConfig struct {
	Enabled bool       `yaml:"enabled"`
	Header  string     `yaml:"header"`
	APIKeys []string   `yaml:"api_keys"`
	JWT     JWTConfig  `yaml:"jwt"`
	MTLS    MTLSConfig `yaml:"mtls"`

	// Introspection validates opaque bearer tokens with an RFC 7662
	// endpoint, for routes with auth_mode introspection.
	Introspection IntrospectionConfig `yaml:"introspection"`
}

// JWTConfig controls validation of bearer tokens on routes whose
// auth_mode is "jwt" or "either". It's unused (and may be left out of
// the config entirely) when no route uses either mode.
type JWTConfig struct {
	// Algorithm is the one signing algorithm tokens must use: "HS256"
	// or "RS256". Tokens signed with anything else — including "none" —
	// are rejected, which is what prevents algorithm-confusion attacks.
	Algorithm string `yaml:"algorithm"`

	// Secret is the HS256 shared secret. SecretEnv names an environment
	// variable to read it from instead, which keeps the secret out of
	// the config file; set exactly one of the two. Must be at least 32
	// bytes, the minimum RFC 7518 allows for HS256.
	Secret    string `yaml:"secret"`
	SecretEnv string `yaml:"secret_env"`

	// PublicKeyFile is the path to a PEM-encoded RSA public key used to
	// verify RS256 signatures.
	PublicKeyFile string `yaml:"public_key_file"`

	// Issuer and Audience, when set, must match the token's iss claim
	// and one of its aud values respectively. Left empty, those claims
	// aren't checked.
	Issuer   string `yaml:"issuer"`
	Audience string `yaml:"audience"`

	// Leeway is the clock skew tolerated when checking exp and nbf.
	Leeway Duration `yaml:"leeway"`

	// ClientIDClaim names the claim whose value identifies the client for
	// rate limiting. Defaults to "sub". A token missing it is rejected.
	ClientIDClaim string `yaml:"client_id_claim"`

	// TierClaim, when set, names a claim whose value picks the client's
	// rate-limit tier (e.g. "free" or "premium"). A token without that
	// claim, or naming a tier that isn't configured, gets the "default"
	// tier.
	TierClaim string `yaml:"tier_claim"`
}

// HMACSecret returns the HS256 secret, read from SecretEnv if that's set
// and from Secret otherwise. Errors never include the secret itself.
func (j JWTConfig) HMACSecret() ([]byte, error) {
	if j.Secret != "" && j.SecretEnv != "" {
		return nil, fmt.Errorf("auth.jwt: set only one of secret and secret_env")
	}
	secret := j.Secret
	if j.SecretEnv != "" {
		secret = os.Getenv(j.SecretEnv)
		if secret == "" {
			return nil, fmt.Errorf("auth.jwt: environment variable %s named by secret_env is empty or unset", j.SecretEnv)
		}
	}
	if secret == "" {
		return nil, fmt.Errorf("auth.jwt: secret or secret_env is required for HS256")
	}
	if len(secret) < 32 {
		return nil, fmt.Errorf("auth.jwt: HS256 secret must be at least 32 bytes")
	}
	return []byte(secret), nil
}

// CORSConfig controls the CORS middleware.
type CORSConfig struct {
	Enabled          bool     `yaml:"enabled"`
	AllowedOrigins   []string `yaml:"allowed_origins"`
	AllowedMethods   []string `yaml:"allowed_methods"`
	AllowedHeaders   []string `yaml:"allowed_headers"`
	AllowCredentials bool     `yaml:"allow_credentials"`
	MaxAge           int      `yaml:"max_age"`
}

// Route maps incoming requests to a backend target, either by path
// prefix or by hostname. At least one of PathPrefix / Host must be set.
type Route struct {
	PathPrefix     string              `yaml:"path_prefix"`
	Host           string              `yaml:"host"`
	Target         string              `yaml:"target"`
	Cache          RouteCache          `yaml:"cache"`
	CircuitBreaker RouteCircuitBreaker `yaml:"circuit_breaker"`

	// AuthMode is the credential this route requires when auth is
	// enabled: "api_key" (the default), "jwt", "mtls", "introspection",
	// or "either".
	AuthMode string `yaml:"auth_mode"`

	// BackendTLS configures TLS from Gatekeeper to this route's backend
	// (every backend, unless one sets its own).
	BackendTLS BackendTLSConfig `yaml:"backend_tls"`

	// Backends, used instead of Target, spreads the route over several
	// backends (see EffectiveBackends). Target and Backends are mutually
	// exclusive; a route with a single Target is a one-backend pool and
	// behaves exactly as it did before load balancing existed.
	Backends []BackendConfig `yaml:"backends"`

	// Discovery, if set, takes the route's backends from a service
	// registry. Backends then lists static backends kept as a fallback
	// (see DiscoveryConfig.FallbackToStatic), and Target must be empty.
	Discovery *DiscoveryConfig `yaml:"discovery,omitempty"`

	// LBStrategy picks a backend per request: round_robin (the default),
	// least_connections, weighted_round_robin, random, ip_hash, or
	// consistent_hash.
	LBStrategy string `yaml:"lb_strategy"`

	// LBHashHeader is the request header consistent_hash keys on; empty
	// means the client IP.
	LBHashHeader string `yaml:"lb_hash_header"`

	HealthCheck        HealthCheckConfig   `yaml:"health_check"`
	PassiveHealthCheck PassiveHealthConfig `yaml:"passive_health_check"`

	// DrainTimeout bounds how long a backend removed by a config reload
	// may keep serving its in-flight requests before they're cancelled.
	// Defaults to 30s.
	DrainTimeout Duration `yaml:"drain_timeout"`

	// WebSocket toggles proxying of WebSocket upgrade requests on this
	// route. Defaults to true when unset; set it to false to refuse
	// upgrades with 403 while still proxying plain HTTP.
	WebSocket *bool `yaml:"websocket"`

	// WSIdleTimeout closes a proxied WebSocket connection once no frame
	// has crossed it in either direction for this long. Defaults to
	// DefaultWSIdleTimeout when unset.
	WSIdleTimeout Duration `yaml:"ws_idle_timeout"`

	// WSMaxConnections caps concurrent WebSocket connections on this
	// route; extra upgrade requests get 503. 0 (the default) means no cap.
	WSMaxConnections int `yaml:"ws_max_connections"`

	// WSMaxConnectionsPerClient caps concurrent WebSocket connections on
	// this route per client — identified the same way the rate limiter
	// identifies clients. Extra upgrade requests get 429. 0 (the default)
	// means no cap.
	WSMaxConnectionsPerClient int `yaml:"ws_max_connections_per_client"`

	// WSAllowedOrigins, when non-empty, restricts which Origin header
	// values may open a WebSocket on this route; others get 403. "*"
	// allows any origin. A request without an Origin header (a non-browser
	// client) is not affected.
	WSAllowedOrigins []string `yaml:"ws_allowed_origins"`

	// Transform rewrites the request forwarded to the backend and the
	// response returned to the client. Unset means no change.
	Transform RouteTransform `yaml:"transform"`

	// AccessControl overrides the global access_control allow/deny
	// settings for this route. Nil inherits them.
	AccessControl *RouteAccessControl `yaml:"access_control,omitempty"`

	// TrafficSplit splits the route's traffic between variants, each with
	// its own backends; the route then has no target or backends of its
	// own. Nil proxies the route as before.
	TrafficSplit *TrafficSplitConfig `yaml:"traffic_split,omitempty"`

	// FaultInjection injects delays, aborts, and connection resets into a
	// share of the route's requests, for resilience testing. Nil (the
	// default) injects nothing and costs nothing.
	FaultInjection *RouteFaultConfig `yaml:"fault_injection,omitempty"`

	// Validation checks requests against an OpenAPI spec before they're
	// forwarded. Nil (the default) checks nothing and costs nothing.
	Validation *RouteValidation `yaml:"validation,omitempty"`

	// GRPC makes the route a gRPC route (see RouteGRPC). Nil, or
	// enabled: false, proxies the route as before.
	GRPC *RouteGRPC `yaml:"grpc,omitempty"`

	// Compression compresses responses and, optionally, inflates gzip
	// request bodies (see RouteCompression). Nil (the default) changes
	// nothing and costs nothing.
	Compression *RouteCompression `yaml:"compression,omitempty"`

	// Mirror copies a share of the route's requests to shadow backends,
	// fire and forget (see RouteMirror). Nil (the default) mirrors
	// nothing and costs nothing.
	Mirror *RouteMirror `yaml:"mirror,omitempty"`
}

// DefaultWSIdleTimeout is the WebSocket idle timeout applied to a route
// that doesn't set ws_idle_timeout.
const DefaultWSIdleTimeout = 5 * time.Minute

// WebSocketEnabled reports whether WebSocket upgrades are proxied on this
// route, applying the "enabled by default" rule for a route built without
// going through Load/applyDefaults (e.g. constructed directly in tests).
func (r Route) WebSocketEnabled() bool {
	return r.WebSocket == nil || *r.WebSocket
}

// EffectiveWSIdleTimeout returns the route's WebSocket idle timeout,
// applying DefaultWSIdleTimeout for a route built without going through
// Load/applyDefaults.
func (r Route) EffectiveWSIdleTimeout() time.Duration {
	if r.WSIdleTimeout.Duration <= 0 {
		return DefaultWSIdleTimeout
	}
	return r.WSIdleTimeout.Duration
}

// Label identifies the route in metrics, logs, and the admin API: its
// path prefix, or its host if it has no path prefix, or — for a gRPC
// route matched by service and method alone — "grpc:" and its match
// rules.
func (r Route) Label() string {
	if r.PathPrefix != "" {
		return r.PathPrefix
	}
	if r.Host == "" && r.GRPCEnabled() && len(r.GRPC.Match) > 0 {
		return r.grpcLabel()
	}
	return r.Host
}

// EffectiveAuthMode returns the route's auth mode, applying the
// "api_key by default" rule for a route built without going through
// Load/applyDefaults (e.g. constructed directly in tests).
func (r Route) EffectiveAuthMode() string {
	if r.AuthMode == "" {
		return AuthModeAPIKey
	}
	return r.AuthMode
}

// RouteCache controls response caching of GET requests for one route.
type RouteCache struct {
	// Enabled toggles caching for this route. Defaults to true when
	// unset; set it to false explicitly to opt this route out of
	// caching entirely.
	Enabled *bool `yaml:"enabled"`

	// TTL is how long a cached response stays valid before the next
	// request for the same key goes to the backend again. Defaults to
	// 60s when unset.
	TTL Duration `yaml:"ttl"`
}

// IsEnabled reports whether caching is on for this route, applying the
// "enabled by default" rule for a route built without going through
// Load/applyDefaults (e.g. constructed directly in tests).
func (rc RouteCache) IsEnabled() bool {
	return rc.Enabled == nil || *rc.Enabled
}

// RouteCircuitBreaker controls the circuit breaker wrapped around
// backend calls for one route. See the "Circuit breaker" section of
// README.md for the state machine this configures.
type RouteCircuitBreaker struct {
	// Enabled toggles the circuit breaker for this route. Defaults to
	// true when unset.
	Enabled *bool `yaml:"enabled"`

	// FailureThreshold is how many consecutive failed backend attempts
	// (a timeout, connection error, or 5xx — the same definition the
	// retry logic uses) trip the breaker from Closed to Open. Any
	// success resets the count. Defaults to 5 when unset.
	FailureThreshold int `yaml:"failure_threshold"`

	// OpenDuration is the cooldown the breaker spends in Open before
	// admitting a trial request in Half-Open. Defaults to 30s when unset.
	OpenDuration Duration `yaml:"open_duration"`

	// HalfOpenMaxRequests caps how many trial requests are let through
	// concurrently while Half-Open. Defaults to 1 when unset.
	HalfOpenMaxRequests int `yaml:"half_open_max_requests"`

	// HalfOpenSuccessesToClose is how many Half-Open trial successes
	// close the breaker again. Defaults to 1 when unset.
	HalfOpenSuccessesToClose int `yaml:"half_open_successes_to_close"`

	// HalfOpenFailuresToReopen is how many Half-Open trial failures
	// re-open the breaker. Defaults to 1 when unset.
	HalfOpenFailuresToReopen int `yaml:"half_open_failures_to_reopen"`
}

// IsEnabled reports whether the circuit breaker is on for this route,
// applying the "enabled by default" rule for a route built without going
// through Load/applyDefaults (e.g. constructed directly in tests).
func (rc RouteCircuitBreaker) IsEnabled() bool {
	return rc.Enabled == nil || *rc.Enabled
}

// MetricsConfig controls the Prometheus-compatible metrics endpoint.
type MetricsConfig struct {
	Enabled bool   `yaml:"enabled"`
	Path    string `yaml:"path"`
}

// ProxyConfig controls how requests are forwarded to backend services:
// the per-attempt timeout and the retry/backoff policy applied when an
// attempt fails.
type ProxyConfig struct {
	// Timeout bounds how long a single attempt to reach the backend may
	// take. It applies per attempt, not to the overall request including
	// retries — a request that retries 3 times can take up to roughly
	// 3x Timeout plus backoff delays.
	Timeout Duration `yaml:"timeout"`

	Retry RetryConfig `yaml:"retry"`
}

// RetryConfig controls retries for backend requests that fail with a
// timeout, a connection error, or a 5xx response. 4xx responses are
// never retried, since those indicate a client error the retry can't fix.
type RetryConfig struct {
	// MaxRetries is how many additional attempts are made after the
	// first one fails. 0 disables retries.
	MaxRetries int `yaml:"max_retries"`

	// BaseBackoff is the delay before the first retry. Each subsequent
	// retry's delay doubles, up to MaxBackoff, and a random jitter is
	// applied so many clients retrying at once don't hit the backend in
	// lockstep.
	BaseBackoff Duration `yaml:"base_backoff"`

	// MaxBackoff caps the backoff delay regardless of attempt count.
	MaxBackoff Duration `yaml:"max_backoff"`
}

// Load reads and parses the YAML config file at path, applies defaults
// for any unset fields, and validates the result.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}

	cfg := &Config{}
	if err := yaml.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", path, err)
	}

	cfg.applyDefaults()

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("config: invalid: %w", err)
	}

	return cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Server.ListenAddr == "" {
		c.Server.ListenAddr = ":8080"
	}
	if c.Server.ReadTimeout.Duration == 0 {
		c.Server.ReadTimeout.Duration = 10 * time.Second
	}
	if c.Server.WriteTimeout.Duration == 0 {
		c.Server.WriteTimeout.Duration = 10 * time.Second
	}
	if c.Server.IdleTimeout.Duration == 0 {
		c.Server.IdleTimeout.Duration = 60 * time.Second
	}
	c.Server.HTTP2.applyDefaults(c.Server)

	if c.Storage.Backend == "" {
		c.Storage.Backend = "memory"
	}
	if c.Storage.Redis.DialTimeout.Duration == 0 {
		c.Storage.Redis.DialTimeout.Duration = 2 * time.Second
	}

	if c.RateLimit.Algorithm == "" {
		c.RateLimit.Algorithm = "token_bucket"
	}
	if c.RateLimit.Scope == "" {
		c.RateLimit.Scope = "ip"
	}
	if c.RateLimit.Tiers == nil {
		c.RateLimit.Tiers = map[string]TierLimit{}
	}
	if _, ok := c.RateLimit.Tiers["default"]; !ok {
		c.RateLimit.Tiers["default"] = TierLimit{RequestsPerSecond: 1, Burst: 1}
	}
	if c.RateLimit.Clients == nil {
		c.RateLimit.Clients = map[string]string{}
	}

	if c.Auth.Header == "" {
		c.Auth.Header = "X-API-Key"
	}
	if c.Auth.JWT.ClientIDClaim == "" {
		c.Auth.JWT.ClientIDClaim = "sub"
	}
	c.Auth.MTLS.applyDefaults()
	c.Auth.Introspection.applyDefaults()
	c.TLS.applyDefaults()
	c.Tracing.applyDefaults()
	c.Admin.applyDefaults()
	c.applyTransformDefaults()
	c.applyAccessControlDefaults()
	c.applyTrafficSplitDefaults()
	c.FaultInjection.applyDefaults()
	c.applyValidationDefaults()
	c.applyGRPCDefaults()
	c.applyCompressionDefaults()
	c.applyMirrorDefaults()
	c.applyDiscoveryDefaults()
	c.Quotas.applyDefaults()
	c.APIKeys.Managed.applyDefaults()

	if c.Metrics.Path == "" {
		c.Metrics.Path = "/metrics"
	}

	if c.Proxy.Timeout.Duration == 0 {
		c.Proxy.Timeout.Duration = 5 * time.Second
	}
	if c.Proxy.Retry.MaxRetries == 0 {
		c.Proxy.Retry.MaxRetries = 3
	}
	if c.Proxy.Retry.BaseBackoff.Duration == 0 {
		c.Proxy.Retry.BaseBackoff.Duration = 100 * time.Millisecond
	}
	if c.Proxy.Retry.MaxBackoff.Duration == 0 {
		c.Proxy.Retry.MaxBackoff.Duration = 2 * time.Second
	}

	for i := range c.Routes {
		if c.Routes[i].AuthMode == "" {
			c.Routes[i].AuthMode = AuthModeAPIKey
		}
		if c.Routes[i].Cache.Enabled == nil {
			enabled := true
			c.Routes[i].Cache.Enabled = &enabled
		}
		if c.Routes[i].Cache.TTL.Duration == 0 {
			c.Routes[i].Cache.TTL.Duration = 60 * time.Second
		}
		if c.Routes[i].WebSocket == nil {
			enabled := true
			c.Routes[i].WebSocket = &enabled
		}
		if c.Routes[i].WSIdleTimeout.Duration == 0 {
			c.Routes[i].WSIdleTimeout.Duration = DefaultWSIdleTimeout
		}

		cb := &c.Routes[i].CircuitBreaker
		if cb.Enabled == nil {
			enabled := true
			cb.Enabled = &enabled
		}
		if cb.FailureThreshold == 0 {
			cb.FailureThreshold = 5
		}
		if cb.OpenDuration.Duration == 0 {
			cb.OpenDuration.Duration = 30 * time.Second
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
}

func (c *Config) validate() error {
	if err := c.Server.HTTP2.validate(); err != nil {
		return err
	}
	if c.Server.HTTP2.AllowH2C && c.TLS.Enabled {
		return fmt.Errorf("server.http2.allow_h2c is for a plain-HTTP listener; with tls.enabled, HTTP/2 is negotiated over TLS instead")
	}

	switch c.Storage.Backend {
	case "memory", "redis":
	default:
		return fmt.Errorf("storage.backend must be \"memory\" or \"redis\", got %q", c.Storage.Backend)
	}
	if c.Storage.Backend == "redis" && c.Storage.Redis.Addr == "" {
		return fmt.Errorf("storage.redis.addr is required when storage.backend is \"redis\"")
	}

	switch c.RateLimit.Algorithm {
	case "token_bucket", "sliding_window_log", "fixed_window":
	default:
		return fmt.Errorf("rate_limit.algorithm must be one of token_bucket, sliding_window_log, fixed_window, got %q", c.RateLimit.Algorithm)
	}

	switch c.RateLimit.Scope {
	case "api_key", "ip", "header":
	default:
		return fmt.Errorf("rate_limit.scope must be one of api_key, ip, header, got %q", c.RateLimit.Scope)
	}
	if c.RateLimit.Scope == "header" && c.RateLimit.HeaderName == "" {
		return fmt.Errorf("rate_limit.header_name is required when rate_limit.scope is \"header\"")
	}

	for name, tier := range c.RateLimit.Tiers {
		if tier.RequestsPerSecond <= 0 {
			return fmt.Errorf("rate_limit.tiers.%s.requests_per_second must be > 0", name)
		}
		if tier.Burst <= 0 {
			return fmt.Errorf("rate_limit.tiers.%s.burst must be > 0", name)
		}
	}

	if len(c.Routes) == 0 {
		return fmt.Errorf("at least one route must be configured")
	}
	for i, r := range c.Routes {
		if r.PathPrefix == "" && r.Host == "" && (!r.GRPCEnabled() || len(r.GRPC.Match) == 0) {
			return fmt.Errorf("routes[%d]: either path_prefix or host must be set (or, on a gRPC route, grpc.match)", i)
		}
		if err := r.validateGRPC(); err != nil {
			return fmt.Errorf("routes[%d]: %w", i, err)
		}
		if err := r.validateBackends(); err != nil {
			return fmt.Errorf("routes[%d]: %w", i, err)
		}
		if err := r.validateTrafficSplit(c.RateLimit.Tiers); err != nil {
			return fmt.Errorf("routes[%d]: %w", i, err)
		}
		if f := r.FaultInjection; f != nil {
			scope := r.FaultScope(c.RateLimit.Tiers)
			scope.ProductionLike = c.FaultInjection.ProductionLike()
			if err := f.Validate(fmt.Sprintf("routes[%d].fault_injection", i), scope); err != nil {
				return err
			}
		}
		if r.Cache.TTL.Duration < 0 {
			return fmt.Errorf("routes[%d]: cache.ttl must be >= 0", i)
		}
		if r.WSIdleTimeout.Duration < 0 {
			return fmt.Errorf("routes[%d]: ws_idle_timeout must be >= 0", i)
		}
		if r.WSMaxConnections < 0 {
			return fmt.Errorf("routes[%d]: ws_max_connections must be >= 0", i)
		}
		if r.WSMaxConnectionsPerClient < 0 {
			return fmt.Errorf("routes[%d]: ws_max_connections_per_client must be >= 0", i)
		}
		for j, o := range r.WSAllowedOrigins {
			if o == "" {
				return fmt.Errorf("routes[%d]: ws_allowed_origins[%d] must not be empty", i, j)
			}
		}

		cb := r.CircuitBreaker
		if cb.FailureThreshold < 0 {
			return fmt.Errorf("routes[%d]: circuit_breaker.failure_threshold must be >= 0", i)
		}
		if cb.OpenDuration.Duration < 0 {
			return fmt.Errorf("routes[%d]: circuit_breaker.open_duration must be >= 0", i)
		}
		if cb.HalfOpenMaxRequests < 0 {
			return fmt.Errorf("routes[%d]: circuit_breaker.half_open_max_requests must be >= 0", i)
		}
		if cb.HalfOpenSuccessesToClose < 0 {
			return fmt.Errorf("routes[%d]: circuit_breaker.half_open_successes_to_close must be >= 0", i)
		}
		if cb.HalfOpenFailuresToReopen < 0 {
			return fmt.Errorf("routes[%d]: circuit_breaker.half_open_failures_to_reopen must be >= 0", i)
		}
	}

	if err := c.TLS.validate(c.Server.ListenAddr); err != nil {
		return err
	}
	if err := c.Tracing.validate(); err != nil {
		return err
	}
	if err := c.Admin.validate(c.Server, c.TLS); err != nil {
		return err
	}
	if err := c.validateTransform(); err != nil {
		return err
	}
	if err := c.validateAccessControl(); err != nil {
		return err
	}
	if err := c.FaultInjection.validate(); err != nil {
		return err
	}
	if err := c.validateValidation(); err != nil {
		return err
	}
	if err := c.validateCompression(); err != nil {
		return err
	}
	if err := c.validateMirrors(); err != nil {
		return err
	}
	if err := c.validateQuotas(); err != nil {
		return err
	}
	if err := c.validateManagedKeys(); err != nil {
		return err
	}

	usesAPIKey, usesJWT, usesEither, usesMTLS, usesIntrospection := false, false, false, false, false
	for i, r := range c.Routes {
		switch r.EffectiveAuthMode() {
		case AuthModeAPIKey:
			usesAPIKey = true
		case AuthModeJWT:
			usesJWT = true
		case AuthModeEither:
			usesEither = true
		case AuthModeMTLS:
			usesMTLS = true
		case AuthModeIntrospection:
			usesIntrospection = true
		default:
			return fmt.Errorf("routes[%d]: auth_mode must be one of api_key, jwt, mtls, introspection, either, got %q", i, r.AuthMode)
		}
	}

	// An "either" route with no API keys configured simply behaves like a
	// "jwt" route, so keys are only mandatory for pure api_key routes.
	if c.Auth.Enabled && usesAPIKey && len(c.Auth.APIKeys) == 0 && !c.ManagedKeysEnabled() {
		return fmt.Errorf("auth.enabled is true but auth.api_keys is empty")
	}
	// "either" needs JWT config unless verified client certificates or
	// introspected tokens can satisfy it instead.
	introspectionInEither := c.Auth.Introspection.Configured() && c.Auth.Introspection.UseInEither
	jwtRequired := usesJWT || (usesEither && !c.TLS.VerifiesClientCerts() && !introspectionInEither)
	if err := c.Auth.JWT.validate(c.Auth.Enabled && jwtRequired); err != nil {
		return err
	}
	if c.Auth.Enabled && usesMTLS && !c.TLS.VerifiesClientCerts() {
		return fmt.Errorf("a route uses auth_mode mtls, which needs tls.enabled: true and tls.client_auth verify_if_given or require_and_verify (with tls.client_ca_file)")
	}
	if err := c.Auth.MTLS.validate(c.RateLimit.Tiers); err != nil {
		return err
	}
	if err := c.Auth.Introspection.validate(c.Auth.Enabled && usesIntrospection, c.RateLimit.Tiers); err != nil {
		return err
	}
	if err := c.validateForwardClaims(); err != nil {
		return err
	}

	if c.Proxy.Timeout.Duration <= 0 {
		return fmt.Errorf("proxy.timeout must be > 0")
	}
	if c.Proxy.Retry.MaxRetries < 0 {
		return fmt.Errorf("proxy.retry.max_retries must be >= 0")
	}
	if c.Proxy.Retry.BaseBackoff.Duration <= 0 {
		return fmt.Errorf("proxy.retry.base_backoff must be > 0")
	}
	if c.Proxy.Retry.MaxBackoff.Duration < c.Proxy.Retry.BaseBackoff.Duration {
		return fmt.Errorf("proxy.retry.max_backoff must be >= proxy.retry.base_backoff")
	}

	return nil
}

// validate checks the JWT settings. required is true when auth is on and
// at least one route accepts JWTs; a jwt block that's present but unused
// is still checked, so a typo surfaces at startup rather than the day a
// route starts relying on it.
func (j JWTConfig) validate(required bool) error {
	if j.Algorithm == "" {
		if required {
			return fmt.Errorf("auth.jwt.algorithm is required when a route uses auth_mode jwt or either")
		}
		return nil
	}

	switch j.Algorithm {
	case "HS256":
		if j.PublicKeyFile != "" {
			return fmt.Errorf("auth.jwt.public_key_file is only used with RS256")
		}
		if _, err := j.HMACSecret(); err != nil {
			return err
		}
	case "RS256":
		if j.PublicKeyFile == "" {
			return fmt.Errorf("auth.jwt.public_key_file is required for RS256")
		}
		if j.Secret != "" || j.SecretEnv != "" {
			return fmt.Errorf("auth.jwt.secret and secret_env are only used with HS256")
		}
	default:
		return fmt.Errorf("auth.jwt.algorithm must be HS256 or RS256, got %q", j.Algorithm)
	}

	if j.Leeway.Duration < 0 {
		return fmt.Errorf("auth.jwt.leeway must be >= 0")
	}
	return nil
}
