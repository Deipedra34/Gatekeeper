package middleware

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/otel/trace"

	"gatekeeper/internal/accesscontrol"
	"gatekeeper/internal/config"
	"gatekeeper/internal/fault"
	"gatekeeper/internal/introspection"
	"gatekeeper/internal/tracing"
)

// Responses to requests on introspection routes that don't get through.
// Like the JWT challenge, none of them says why a token was refused
// (inactive, expired, wrong audience...): the client learns 401, 403,
// 429, or 503 and nothing more.

// writeInsufficientScope answers 403 with an RFC 6750 insufficient_scope
// challenge naming the scopes the route requires (from the config, not
// the token).
func writeInsufficientScope(w http.ResponseWriter, required []string) {
	challenge := `Bearer realm="gatekeeper", error="insufficient_scope"`
	if len(required) > 0 {
		challenge += `, scope="` + strings.Join(required, " ") + `"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	http.Error(w, "forbidden", http.StatusForbidden)
}

// writeAuthUnavailable answers 503 when the introspection endpoint can't
// say whether the token is valid (and on_error doesn't allow a cached
// answer): the request is refused, never let through unchecked.
func writeAuthUnavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	http.Error(w, "authentication temporarily unavailable", http.StatusServiceUnavailable)
}

// writeTooManyAuthAttempts answers 429 when the client's address has
// caused too many introspection calls lately.
func writeTooManyAuthAttempts(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, "too many authentication attempts", http.StatusTooManyRequests)
}

// AuthOption customises Auth.
type AuthOption func(*authOptions)

type authOptions struct {
	introspector *introspection.Introspector
	log          *accesscontrol.LogThrottle
	keys         KeyVerifier
	keyRoute     func(*http.Request) (string, bool)

	keyExpiryWarning time.Duration
}

// WithAuthLog logs refused introspected tokens through t, which rate
// limits them. The gateway passes one long-lived throttle, so a reload
// in the middle of a flood doesn't reset the limit. Without it, they
// aren't logged.
func WithAuthLog(t *accesscontrol.LogThrottle) AuthOption {
	return func(o *authOptions) { o.log = t }
}

// logRefusal logs a refused introspected token: the method and path,
// why (a fixed reason, never the token or what the endpoint said about
// it beyond that), the source address, and where the answer came from.
func logRefusal(t *accesscontrol.LogThrottle, r *http.Request, out authOutcome) {
	if out.method != config.AuthModeIntrospection || out.reason == "" {
		return
	}
	NoteAuthRefusal(r.Context(), out.reason)
	if t == nil {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "auth: introspection: refused %s %q reason=%s source=%s", tracing.Method(r.Method), r.URL.Path, out.reason, sourceAddr(r))
	if out.source != "" {
		b.WriteString(" cache=" + out.source)
	}
	if id, ok := RequestIDFrom(r.Context()); ok {
		b.WriteString(" request_id=" + id)
	}
	if sc := trace.SpanContextFromContext(r.Context()); sc.HasTraceID() {
		b.WriteString(" trace_id=" + sc.TraceID().String())
	}
	t.Printf("%s", b.String())
}

// WithIntrospector has introspection routes validate bearer tokens with
// in. Without it, every request on such a route gets 503: the token
// can't be checked, so it's never accepted.
func WithIntrospector(in *introspection.Introspector) AuthOption {
	return func(o *authOptions) { o.introspector = in }
}

// introspectionAuth decides requests on introspection routes.
type introspectionAuth struct {
	in     *introspection.Introspector
	policy introspection.Policy
	now    func() time.Time
	// forwarded are the headers claims are forwarded in.
	forwarded []string
}

func newIntrospectionAuth(in *introspection.Introspector) *introspectionAuth {
	a := &introspectionAuth{in: in, now: time.Now}
	if in != nil {
		a.policy = introspection.PolicyFor(in.Config())
		a.forwarded = in.ForwardHeaders()
	}
	return a
}

// stripForwarded removes the client's own copies of the headers claims
// are forwarded in, so a backend that trusts them can't be fooled.
func (a *introspectionAuth) stripForwarded(r *http.Request) {
	for _, h := range a.forwarded {
		r.Header.Del(h)
	}
}

// Why a token wasn't checked at all, for logs: the endpoint couldn't
// answer, or the client's address is over its introspection call limit.
const (
	reasonEndpointError = "endpoint_error"
	reasonRateLimited   = "rate_limited"
)

// inEither reports whether either routes accept introspected tokens.
func (a *introspectionAuth) inEither() bool {
	return a.in != nil && a.in.Config().UseInEither
}

// decide authenticates r by introspecting its bearer token.
func (a *introspectionAuth) decide(r *http.Request) authOutcome {
	var source string
	fail := func(reason string, reject func(http.ResponseWriter)) authOutcome {
		return authOutcome{method: config.AuthModeIntrospection, reason: reason, reject: reject, source: source}
	}
	token, presented := bearerToken(r)
	if !presented {
		return fail(introspection.ReasonMissing, bearerChallenge(false))
	}
	if a.in == nil {
		return fail(reasonEndpointError, writeAuthUnavailable)
	}
	out, err := a.in.Introspect(r.Context(), token, sourceAddr(r))
	switch {
	case errors.Is(err, introspection.ErrRateLimited):
		return fail(reasonRateLimited, writeTooManyAuthAttempts)
	case err != nil:
		return fail(reasonEndpointError, writeAuthUnavailable)
	}
	source = out.Source
	if reason := a.policy.Check(out.Response, a.now()); reason != "" {
		if reason == introspection.ReasonInsufficientScope {
			scopes := a.policy.Scopes
			return fail(reason, func(w http.ResponseWriter) { writeInsufficientScope(w, scopes) })
		}
		return fail(reason, bearerChallenge(true))
	}
	id, ok := a.in.Identify(out.Response)
	if !ok {
		return fail(introspection.ReasonNoIdentity, bearerChallenge(true))
	}
	return authOutcome{
		id:      Identity{Method: config.AuthModeIntrospection, Client: id.Client, Tier: id.Tier, Scopes: id.Scopes},
		method:  config.AuthModeIntrospection,
		ok:      true,
		forward: a.in.Forwarded(out.Response),
		source:  source,
	}
}

// isHealthCheck reports whether r is a health check an introspection
// route lets through without a token: a GET or HEAD for exactly one of
// the usual health check paths (/healthz, /health, /livez, /readyz).
// Load balancer probes carry no token, and if they needed one, an
// authorization server outage would fail every gateway's health check —
// turning a degraded service into none. No introspection call is made
// for them, and nothing below them is exempt. (The metrics endpoint and
// the admin API never get this far: they're served outside the gateway.)
func isHealthCheck(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	return slices.Contains(fault.BuiltinExemptPaths, r.URL.Path) && r.URL.Path != "/_dashboard"
}

// sourceAddr is the address introspection calls are counted against:
// the one access control resolved (which believes X-Forwarded-For only
// from trusted proxies), else the connection's peer — never a header a
// client could set to dodge the limit.
func sourceAddr(r *http.Request) string {
	if addr, ok := ClientAddrFrom(r.Context()); ok {
		return addr.String()
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
