package config

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// AuthModeIntrospection requires an opaque bearer token in
// "Authorization: Bearer <token>", validated by calling the RFC 7662
// introspection endpoint in auth.introspection.
const AuthModeIntrospection = "introspection"

// Identity fields an introspected token can be identified by, for
// IntrospectionConfig.IdentityField.
const (
	IntrospectionIdentitySub      = "sub"
	IntrospectionIdentityClientID = "client_id"
	IntrospectionIdentityUsername = "username"
)

// What to do when the introspection endpoint can't answer, for
// IntrospectionConfig.OnError.
const (
	// IntrospectionFailClosed rejects the request with 503. The default.
	IntrospectionFailClosed = "fail_closed"
	// IntrospectionStaleWhileError accepts a token the endpoint confirmed
	// active within the last max_stale, from the cache.
	IntrospectionStaleWhileError = "stale_while_error"
)

// Introspection defaults, applied to the settings left out.
const (
	DefaultIntrospectionTimeout          = 2 * time.Second
	DefaultIntrospectionCacheTTL         = 30 * time.Second
	DefaultIntrospectionMaxStale         = 5 * time.Minute
	DefaultIntrospectionMaxResponseBytes = 64 << 10
	DefaultIntrospectionMaxIdleConns     = 32
	DefaultIntrospectionMaxConns         = 64
)

// Upper bounds on the introspection settings, so a typo can't switch a
// safety limit off.
const (
	maxIntrospectionTimeout          = 30 * time.Second
	maxIntrospectionCacheTTL         = time.Hour
	maxIntrospectionNegativeCacheTTL = 5 * time.Minute
	maxIntrospectionMaxStale         = time.Hour
	maxIntrospectionResponseBytes    = 1 << 20
)

// IntrospectionConfig validates opaque OAuth2 bearer tokens with an RFC
// 7662 introspection endpoint, for routes whose auth_mode is
// "introspection" (and "either" routes, with use_in_either). It's unused,
// and may be left out, when no route needs it.
type IntrospectionConfig struct {
	// Endpoint is the authorization server's introspection URL. It must
	// be https unless AllowInsecureHTTP is set.
	Endpoint string `yaml:"endpoint"`

	// ClientID authenticates the gateway to the endpoint (HTTP Basic),
	// with the secret read from ClientSecretEnv or ClientSecretFile.
	ClientID string `yaml:"client_id"`
	// ClientSecretEnv names an environment variable holding the client
	// secret; ClientSecretFile names a file holding it (one trailing
	// newline is ignored). Set exactly one. The secret itself never goes
	// in the config file.
	ClientSecretEnv  string `yaml:"client_secret_env,omitempty"`
	ClientSecretFile string `yaml:"client_secret_file,omitempty"`

	// Timeout bounds one call to the endpoint. Defaults to 2s.
	Timeout Duration `yaml:"timeout"`

	// RequiredScopes must all be in the token's scope; a token lacking
	// one gets 403. RequiredAudience, when set, must be one of the
	// token's aud values, and Issuer, when set, must equal its iss.
	RequiredScopes   []string `yaml:"required_scopes,omitempty"`
	RequiredAudience string   `yaml:"required_audience,omitempty"`
	Issuer           string   `yaml:"issuer,omitempty"`

	// Leeway is the clock skew tolerated when checking exp and nbf.
	Leeway Duration `yaml:"leeway,omitempty"`

	// IdentityField is the response field identifying the client for
	// rate limiting: sub (the default), client_id, or username. A token
	// whose response lacks it is rejected.
	IdentityField string `yaml:"identity_field"`

	// TierClaim names a response field whose string value picks the
	// client's tier; TierScopes give a tier to tokens carrying a scope,
	// the first match winning. A tier claim, when present, wins over
	// scopes. A token matching neither, or naming a tier that isn't
	// configured, gets "default".
	TierClaim  string                   `yaml:"tier_claim,omitempty"`
	TierScopes []IntrospectionTierScope `yaml:"tier_scopes,omitempty"`

	// ForwardClaims maps response fields to request headers they're
	// forwarded to the backend in (e.g. sub: X-Auth-Subject). Copies of
	// those headers the client sent are always removed first, on every
	// route, so they can't be spoofed.
	ForwardClaims map[string]string `yaml:"forward_claims,omitempty"`

	// CacheTTL bounds how long an active token's introspection result is
	// reused without asking the endpoint again; it's also never reused
	// past the token's exp. Defaults to 30s. It's how long a revoked
	// token can still get through.
	CacheTTL Duration `yaml:"cache_ttl"`
	// NegativeCacheTTL, when set, caches inactive results that long, so
	// a token sent again and again costs one call per period. 0 (the
	// default) doesn't cache them.
	NegativeCacheTTL Duration `yaml:"negative_cache_ttl,omitempty"`

	// OnError is fail_closed (the default: reject with 503 while the
	// endpoint can't answer) or stale_while_error (accept a token the
	// endpoint confirmed active within the last MaxStale, and not yet
	// expired).
	OnError string `yaml:"on_error"`
	// MaxStale bounds stale_while_error. Defaults to 5m.
	MaxStale Duration `yaml:"max_stale,omitempty"`

	// MaxResponseBytes caps the endpoint's response. Defaults to 64 KiB.
	MaxResponseBytes int64 `yaml:"max_response_bytes,omitempty"`
	// MaxIdleConns and MaxConns size the dedicated connection pool to
	// the endpoint. Default 32 and 64.
	MaxIdleConns int `yaml:"max_idle_conns,omitempty"`
	MaxConns     int `yaml:"max_conns,omitempty"`

	// CircuitBreaker trips after consecutive failed calls, failing
	// requests fast (or serving stale results) until the endpoint
	// recovers.
	CircuitBreaker IntrospectionBreaker `yaml:"circuit_breaker"`

	// PerIPRateLimit bounds the introspection calls one source address
	// can cause (cached tokens cost nothing), so a flood of made-up
	// tokens can't overload the authorization server. A client over it
	// gets 429.
	PerIPRateLimit IntrospectionRateLimit `yaml:"per_ip_rate_limit"`

	// UseInEither lets routes with auth_mode either accept introspected
	// tokens too, after an API key and a JWT. Defaults to false.
	UseInEither bool `yaml:"use_in_either,omitempty"`

	// AllowInsecureHTTP permits an http:// endpoint, for local
	// development only: tokens and the client secret then cross the
	// network in plain text. Gatekeeper logs a warning at every load.
	AllowInsecureHTTP bool `yaml:"allow_insecure_http,omitempty"`
}

// IntrospectionTierScope gives Tier to tokens carrying Scope.
type IntrospectionTierScope struct {
	Scope string `yaml:"scope"`
	Tier  string `yaml:"tier"`
}

// IntrospectionBreaker configures the circuit breaker around the
// endpoint.
type IntrospectionBreaker struct {
	// FailureThreshold is how many failed calls in a row open it.
	// Defaults to 5.
	FailureThreshold int `yaml:"failure_threshold"`
	// OpenDuration is how long it stays open before a trial call.
	// Defaults to 30s.
	OpenDuration Duration `yaml:"open_duration"`
}

// IntrospectionRateLimit is a token bucket per source address.
type IntrospectionRateLimit struct {
	// RequestsPerSecond and Burst default to 10 and 20.
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	Burst             int64   `yaml:"burst"`
}

// maxSecretFileBytes bounds a client_secret_file.
const maxSecretFileBytes = 4096

// ClientSecret returns the client secret, read from ClientSecretEnv or
// ClientSecretFile — whichever is set — at the time of the call, so a
// reload picks up a rotated secret. Errors name the variable or file,
// never the secret.
func (i IntrospectionConfig) ClientSecret() (string, error) {
	switch {
	case i.ClientSecretEnv != "" && i.ClientSecretFile != "":
		return "", fmt.Errorf("auth.introspection: set only one of client_secret_env and client_secret_file")
	case i.ClientSecretEnv != "":
		secret := os.Getenv(i.ClientSecretEnv)
		if secret == "" {
			return "", fmt.Errorf("auth.introspection: environment variable %s named by client_secret_env is empty or unset", i.ClientSecretEnv)
		}
		return secret, nil
	case i.ClientSecretFile != "":
		info, err := os.Stat(i.ClientSecretFile)
		if err != nil {
			return "", fmt.Errorf("auth.introspection: client_secret_file %s: %w", i.ClientSecretFile, pathErr(err))
		}
		if info.Size() > maxSecretFileBytes {
			return "", fmt.Errorf("auth.introspection: client_secret_file %s is larger than %d bytes", i.ClientSecretFile, maxSecretFileBytes)
		}
		raw, err := os.ReadFile(i.ClientSecretFile)
		if err != nil {
			return "", fmt.Errorf("auth.introspection: client_secret_file %s: %w", i.ClientSecretFile, pathErr(err))
		}
		secret := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
		if secret == "" {
			return "", fmt.Errorf("auth.introspection: client_secret_file %s is empty", i.ClientSecretFile)
		}
		return secret, nil
	}
	return "", fmt.Errorf("auth.introspection: client_secret_env or client_secret_file is required; the secret itself never goes in the config")
}

// pathErr strips the path from a *fs.PathError, which the caller names
// already.
func pathErr(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// validateEndpoint checks Endpoint is an absolute https URL (http only
// with AllowInsecureHTTP) with a host, and no credentials or fragment in
// it: the client authenticates with Basic auth, never the URL.
func (i IntrospectionConfig) validateEndpoint() error {
	u, err := url.Parse(i.Endpoint)
	if err != nil {
		return fmt.Errorf("auth.introspection.endpoint is not a valid URL: %w", err)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && i.AllowInsecureHTTP:
	case u.Scheme == "http":
		return fmt.Errorf("auth.introspection.endpoint must use https: tokens and the client secret would cross the network in plain text (set allow_insecure_http: true for local development only)")
	default:
		return fmt.Errorf("auth.introspection.endpoint must be an https URL, got scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("auth.introspection.endpoint must include a host")
	}
	if u.User != nil {
		return fmt.Errorf("auth.introspection.endpoint must not carry credentials; use client_id and client_secret_env or client_secret_file")
	}
	if u.Fragment != "" {
		return fmt.Errorf("auth.introspection.endpoint must not have a fragment")
	}
	return nil
}

// Insecure reports whether the endpoint is plain http, which
// AllowInsecureHTTP permits for local development.
func (i IntrospectionConfig) Insecure() bool {
	u, err := url.Parse(i.Endpoint)
	return err == nil && u.Scheme == "http"
}

// Configured reports whether an introspection endpoint is set up.
func (i IntrospectionConfig) Configured() bool { return i.Endpoint != "" }

func (i *IntrospectionConfig) applyDefaults() {
	if i.Timeout.Duration == 0 {
		i.Timeout.Duration = DefaultIntrospectionTimeout
	}
	if i.IdentityField == "" {
		i.IdentityField = IntrospectionIdentitySub
	}
	if i.CacheTTL.Duration == 0 {
		i.CacheTTL.Duration = DefaultIntrospectionCacheTTL
	}
	if i.OnError == "" {
		i.OnError = IntrospectionFailClosed
	}
	if i.MaxStale.Duration == 0 {
		i.MaxStale.Duration = DefaultIntrospectionMaxStale
	}
	if i.MaxResponseBytes == 0 {
		i.MaxResponseBytes = DefaultIntrospectionMaxResponseBytes
	}
	if i.MaxIdleConns == 0 {
		i.MaxIdleConns = DefaultIntrospectionMaxIdleConns
	}
	if i.MaxConns == 0 {
		i.MaxConns = DefaultIntrospectionMaxConns
	}
	if i.CircuitBreaker.FailureThreshold == 0 {
		i.CircuitBreaker.FailureThreshold = 5
	}
	if i.CircuitBreaker.OpenDuration.Duration == 0 {
		i.CircuitBreaker.OpenDuration.Duration = 30 * time.Second
	}
	if i.PerIPRateLimit.RequestsPerSecond == 0 {
		i.PerIPRateLimit.RequestsPerSecond = 10
	}
	if i.PerIPRateLimit.Burst == 0 {
		i.PerIPRateLimit.Burst = 20
	}
}

// WithDefaults returns i with every unset setting given its default, for
// a config built without going through Load.
func (i IntrospectionConfig) WithDefaults() IntrospectionConfig {
	i.applyDefaults()
	return i
}

// validate checks the section. required is true when auth is on and a
// route relies on introspection; a section that's present but unused is
// still checked, so a typo surfaces at startup.
func (i IntrospectionConfig) validate(required bool, tiers map[string]TierLimit) error {
	if !i.Configured() {
		if required {
			return fmt.Errorf("auth.introspection.endpoint is required when a route uses auth_mode introspection (or either, with use_in_either)")
		}
		return nil
	}
	if err := i.validateEndpoint(); err != nil {
		return err
	}
	if i.ClientID == "" {
		return fmt.Errorf("auth.introspection.client_id is required")
	}
	if _, err := i.ClientSecret(); err != nil {
		return err
	}
	switch i.IdentityField {
	case IntrospectionIdentitySub, IntrospectionIdentityClientID, IntrospectionIdentityUsername:
	default:
		return fmt.Errorf("auth.introspection.identity_field must be sub, client_id, or username, got %q", i.IdentityField)
	}
	switch i.OnError {
	case IntrospectionFailClosed, IntrospectionStaleWhileError:
	default:
		return fmt.Errorf("auth.introspection.on_error must be fail_closed or stale_while_error, got %q", i.OnError)
	}
	if d := i.Timeout.Duration; d <= 0 || d > maxIntrospectionTimeout {
		return fmt.Errorf("auth.introspection.timeout must be above 0 and at most %s", maxIntrospectionTimeout)
	}
	if d := i.CacheTTL.Duration; d < time.Second || d > maxIntrospectionCacheTTL {
		return fmt.Errorf("auth.introspection.cache_ttl must be between 1s and %s", maxIntrospectionCacheTTL)
	}
	if d := i.NegativeCacheTTL.Duration; d < 0 || d > maxIntrospectionNegativeCacheTTL {
		return fmt.Errorf("auth.introspection.negative_cache_ttl must be between 0 and %s", maxIntrospectionNegativeCacheTTL)
	}
	if d := i.MaxStale.Duration; d <= 0 || d > maxIntrospectionMaxStale {
		return fmt.Errorf("auth.introspection.max_stale must be above 0 and at most %s", maxIntrospectionMaxStale)
	}
	if i.Leeway.Duration < 0 || i.Leeway.Duration > 5*time.Minute {
		return fmt.Errorf("auth.introspection.leeway must be between 0 and 5m")
	}
	if n := i.MaxResponseBytes; n <= 0 || n > maxIntrospectionResponseBytes {
		return fmt.Errorf("auth.introspection.max_response_bytes must be between 1 and %d", maxIntrospectionResponseBytes)
	}
	if i.MaxIdleConns < 0 || i.MaxConns < 0 {
		return fmt.Errorf("auth.introspection.max_idle_conns and max_conns must be >= 0")
	}
	if i.CircuitBreaker.FailureThreshold < 0 || i.CircuitBreaker.OpenDuration.Duration < 0 {
		return fmt.Errorf("auth.introspection.circuit_breaker settings must be >= 0")
	}
	if i.PerIPRateLimit.RequestsPerSecond < 0 || i.PerIPRateLimit.Burst < 0 {
		return fmt.Errorf("auth.introspection.per_ip_rate_limit settings must be >= 0")
	}
	for j, s := range i.RequiredScopes {
		if s == "" {
			return fmt.Errorf("auth.introspection.required_scopes[%d] is empty", j)
		}
	}
	for j, ts := range i.TierScopes {
		if ts.Scope == "" {
			return fmt.Errorf("auth.introspection.tier_scopes[%d].scope is required", j)
		}
		if _, ok := tiers[ts.Tier]; !ok {
			return fmt.Errorf("auth.introspection.tier_scopes[%d].tier %q is not a configured rate_limit tier", j, ts.Tier)
		}
	}
	return nil
}

// credentialHeaders carry credentials; claims are never forwarded in them.
var credentialHeaders = []string{"Authorization", "Proxy-Authorization", "Cookie"}

// validateForwardClaims checks auth.introspection.forward_claims: each
// claim names a response field, and each header is a valid name that a
// transform could change too (not hop-by-hop, a forwarding header, or
// the request ID header), isn't a credential header, and isn't used for
// two claims.
func (c *Config) validateForwardClaims() error {
	seen := map[string]string{}
	for _, claim := range sortedKeys(c.Auth.Introspection.ForwardClaims) {
		header := c.Auth.Introspection.ForwardClaims[claim]
		where := "auth.introspection.forward_claims." + claim
		if claim == "" {
			return fmt.Errorf("auth.introspection.forward_claims has an empty claim name")
		}
		if !validHeaderName(header) {
			return fmt.Errorf("%s: %q is not a valid header name", where, header)
		}
		canon := http.CanonicalHeaderKey(header)
		if why := c.protectedHeader("request", header); why != "" {
			return fmt.Errorf("%s: claims can't be forwarded in %s: %s", where, canon, why)
		}
		for _, h := range append(credentialHeaders, http.CanonicalHeaderKey(c.Auth.Header)) {
			if canon == h {
				return fmt.Errorf("%s: claims can't be forwarded in %s, which carries credentials", where, canon)
			}
		}
		if prev, dup := seen[canon]; dup {
			return fmt.Errorf("%s: %s already forwards claim %s", where, canon, prev)
		}
		seen[canon] = claim
	}
	return nil
}
