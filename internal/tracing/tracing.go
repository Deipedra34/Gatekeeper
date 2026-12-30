// Package tracing wires Gatekeeper into OpenTelemetry: it builds the
// tracer provider and OTLP (or stdout) exporter from config, creates the
// server span for each request, and gives the rest of the gateway small
// helpers to start child spans and propagate W3C trace context to
// backends.
//
// Components never hold a tracer of their own. They start spans from
// whatever span is already in the request context (see Start), so with
// tracing disabled there is no span in the context, every helper is a
// no-op, and request handling is exactly what it was before tracing
// existed — including forwarding any incoming traceparent untouched.
//
// Privacy: only the attributes set explicitly in this codebase are ever
// recorded — method, route, status code, tier, a keyed hash of the
// client identity, and similar. Headers, credentials, cookies, bodies,
// query strings, and raw error messages (which can embed URLs) never
// become span data.
package tracing

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"syscall"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// ScopeName is the instrumentation scope of every Gatekeeper span.
const ScopeName = "gatekeeper"

// Span names for the request pipeline's stages.
const (
	SpanAuth                = "auth"
	SpanIntrospection       = "auth.introspection"
	SpanRateLimit           = "rate_limit"
	SpanValidation          = "validation"
	SpanCacheLookup         = "cache.lookup"
	SpanCircuitBreaker      = "circuit_breaker.check"
	SpanBackendAttempt      = "backend.attempt"
	SpanWebSocketHandshake  = "websocket.handshake"
	SpanWebSocketConnection = "websocket.connection"
	// SpanMirror is a mirrored request to a shadow backend: a child of
	// the request's server span, linked to it too, ending after it.
	SpanMirror = "mirror"

	// SpanQuota is the usage quota check of a request on a route with a
	// quota.
	SpanQuota = "quota"
)

// Attribute keys. Standard OpenTelemetry semantic-convention names are
// used where one exists; Gatekeeper-specific ones are namespaced.
const (
	AttrHTTPMethod      = attribute.Key("http.request.method")
	AttrHTTPRoute       = attribute.Key("http.route")
	AttrHTTPStatus      = attribute.Key("http.response.status_code")
	AttrURLScheme       = attribute.Key("url.scheme")
	AttrServerAddress   = attribute.Key("server.address")
	AttrServerPort      = attribute.Key("server.port")
	AttrProtocolVersion = attribute.Key("network.protocol.version")
	AttrErrorType       = attribute.Key("error.type")

	AttrAuthMode   = attribute.Key("gatekeeper.auth.mode")
	AttrAuthMethod = attribute.Key("gatekeeper.auth.method")
	AttrAuthResult = attribute.Key("gatekeeper.auth.result")
	// AttrAuthKeyID is the id of the managed API key a request used, set
	// only once its secret checked out. The secret is never recorded.
	AttrAuthKeyID = attribute.Key("auth.key_id")
	// AttrAuthReason is why a managed key (revoked, scope, ...) or an
	// introspected token was refused (inactive,
	// expired, insufficient_scope, endpoint_error, ...): a fixed set,
	// never anything from the token.
	AttrAuthReason = attribute.Key("gatekeeper.auth.reason")

	// AttrIntrospectionCache is where an introspection answer came from:
	// hit, negative_hit, miss, or stale. AttrIntrospectionResult is what
	// an introspection call got: active, inactive, or error. The token
	// itself, and its hash, are never recorded.
	AttrIntrospectionCache  = attribute.Key("gatekeeper.introspection.cache")
	AttrIntrospectionResult = attribute.Key("gatekeeper.introspection.result")

	AttrRateLimitAllowed   = attribute.Key("gatekeeper.ratelimit.allowed")
	AttrRateLimitAlgorithm = attribute.Key("gatekeeper.ratelimit.algorithm")
	AttrRateLimitStore     = attribute.Key("gatekeeper.ratelimit.store")
	AttrRateLimitLimit     = attribute.Key("gatekeeper.ratelimit.limit")
	AttrRateLimitRemaining = attribute.Key("gatekeeper.ratelimit.remaining")
	AttrRateLimitError     = attribute.Key("gatekeeper.ratelimit.store_error")
	AttrClientTier         = attribute.Key("gatekeeper.client.tier")
	AttrClientIDHash       = attribute.Key("gatekeeper.client.id_hash")

	AttrCacheHit = attribute.Key("gatekeeper.cache.hit")

	AttrBreakerState   = attribute.Key("gatekeeper.circuit_breaker.state")
	AttrBreakerAllowed = attribute.Key("gatekeeper.circuit_breaker.allowed")

	AttrBackend = attribute.Key("gatekeeper.backend")
	// AttrDiscoverySource is the kind of service discovery a backend came
	// from (dns, file, consul, kubernetes); absent for configured ones.
	AttrDiscoverySource = attribute.Key("discovery.source")
	AttrAttempt         = attribute.Key("gatekeeper.backend.attempt")
	AttrRetry           = attribute.Key("gatekeeper.backend.retry")

	// AttrTransformPath is the path forwarded to the backend after a
	// route's strip_prefix or rewrite changed it. Never the query.
	AttrTransformPath = attribute.Key("gatekeeper.transform.path")

	AttrAdminIdentity = attribute.Key("gatekeeper.admin.identity")
	AttrAdminResult   = attribute.Key("gatekeeper.admin.result")

	// AttrAccessBlockReason is why IP access control rejected the
	// request (deny_list, not_in_allowlist, auto_ban, manual_ban). Set on
	// the server span of blocked requests only; the client address
	// itself is never recorded.
	AttrAccessBlockReason = attribute.Key("gatekeeper.access_control.block_reason")

	// AttrVariant is the traffic split variant that served the request,
	// and AttrVariantSource how it was chosen (weight, override, rule).
	// Set on the server span of requests to split routes.
	AttrVariant       = attribute.Key("gatekeeper.variant")
	AttrVariantSource = attribute.Key("gatekeeper.variant.source")

	// AttrFaultInjected is the fault injected into the request — "delay",
	// "abort", or "reset", or a delay with one of the others
	// ("delay,abort") — and AttrFaultRule the ID of the rule that decided
	// it. Set on the server span of faulted requests, and on each backend
	// attempt span the fault was injected into.
	AttrFaultInjected = attribute.Key("fault.injected")
	AttrFaultRule     = attribute.Key("gatekeeper.fault.rule")

	// AttrValidationResult is what OpenAPI validation made of the
	// request: "passed", "rejected", "report_only" (invalid, forwarded
	// anyway), or "unmatched" (no operation matched). Set on the
	// validation span and the server span of validated requests.
	// AttrValidationReason is why an invalid one failed (parameter,
	// body, ...), and AttrValidationOperation the operation it resolved
	// to: its operationId, or its method and path template from the spec.
	// None of them carries anything the client sent.
	AttrValidationResult    = attribute.Key("validation.result")
	AttrValidationReason    = attribute.Key("gatekeeper.validation.reason")
	AttrValidationOperation = attribute.Key("gatekeeper.validation.operation")

	// Response compression, set on the server span of requests to a
	// route with compression enabled: whether the gateway compressed the
	// response, the content coding it went out with ("gzip", "br", or
	// "identity"), and, when it wasn't compressed, why not (one of the
	// gatekeeper_compression_skipped_total reasons).
	AttrResponseCompressed = attribute.Key("http.response.compressed")
	AttrResponseEncoding   = attribute.Key("http.response.encoding")
	AttrCompressionSkip    = attribute.Key("gatekeeper.compression.skip_reason")

	// RPC semantic conventions, set on gRPC calls' server and
	// backend.attempt spans: rpc.system is always "grpc".
	AttrRPCSystem         = attribute.Key("rpc.system")
	AttrRPCService        = attribute.Key("rpc.service")
	AttrRPCMethod         = attribute.Key("rpc.method")
	AttrRPCGRPCStatusCode = attribute.Key("rpc.grpc.status_code")

	// AttrMirror is true on a mirror span, and on the server span of a
	// request that was mirrored. AttrMirrorID is the mirrored request's
	// ID (the X-Gatekeeper-Mirror-Id header it carried), and
	// AttrMirrorOutcome what became of it: "success", "error", "timeout",
	// or "status" (a 5xx).
	AttrMirror        = attribute.Key("mirror")
	AttrMirrorID      = attribute.Key("gatekeeper.mirror.id")
	AttrMirrorOutcome = attribute.Key("gatekeeper.mirror.outcome")

	AttrWSRejectReason = attribute.Key("gatekeeper.websocket.reject_reason")
	AttrWSCloseReason  = attribute.Key("gatekeeper.websocket.close_reason")

	// Quota attributes, on the quota span: whether a quota refused the
	// request, what's left of the tightest one after it, its period and
	// group, and what the request costs. quota.store_error marks a check
	// the store failed.
	AttrQuotaExceeded   = attribute.Key("quota.exceeded")
	AttrQuotaRemaining  = attribute.Key("quota.remaining")
	AttrQuotaPeriod     = attribute.Key("gatekeeper.quota.period")
	AttrQuotaGroup      = attribute.Key("gatekeeper.quota.group")
	AttrQuotaCost       = attribute.Key("gatekeeper.quota.cost")
	AttrQuotaStoreError = attribute.Key("gatekeeper.quota.store_error")
)

// Start starts a span named name as a child of the span in ctx, on the
// same tracer provider. Without a span in ctx — tracing disabled — it
// returns a no-op span and ctx unchanged in effect.
func Start(ctx context.Context, name string, opts ...trace.SpanStartOption) (context.Context, trace.Span) {
	return trace.SpanFromContext(ctx).TracerProvider().Tracer(ScopeName).Start(ctx, name, opts...)
}

// Fail marks span as failed with a short, fixed description. Callers
// pass a constant or a classified reason — never a raw error message.
func Fail(span trace.Span, description string) {
	span.SetStatus(codes.Error, description)
}

// Detach returns dst carrying src's span and trace propagator, and
// nothing else of src: not its deadline, its cancellation, or any other
// value. Work that outlives a request — a mirrored copy of it — starts
// its spans from the result, as children of the request's span, under
// dst's own lifetime. With tracing disabled it returns dst.
func Detach(dst, src context.Context) context.Context {
	span := trace.SpanFromContext(src)
	if !span.SpanContext().IsValid() {
		return dst
	}
	if p, ok := src.Value(propagatorKey{}).(propagation.TextMapPropagator); ok {
		dst = withPropagator(dst, p)
	}
	return trace.ContextWithSpan(dst, span)
}

type propagatorKey struct{}

func withPropagator(ctx context.Context, p propagation.TextMapPropagator) context.Context {
	return context.WithValue(ctx, propagatorKey{}, p)
}

// Inject writes ctx's trace context (traceparent, tracestate) and
// baggage into header for an outgoing backend request. It's a no-op when
// tracing is disabled, so incoming trace headers are then forwarded as
// they arrived, as before.
func Inject(ctx context.Context, header http.Header) {
	if p, ok := ctx.Value(propagatorKey{}).(propagation.TextMapPropagator); ok {
		p.Inject(ctx, propagation.HeaderCarrier(header))
	}
}

// hashKey keys HashClientID. It's random per process, so a client ID
// hash can correlate one client's requests within a running gateway but
// can't be reversed by guessing candidate IDs (API keys) offline.
var hashKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("tracing: generating client ID hash key: " + err.Error())
	}
	return k
}()

// HashClientID returns a short keyed hash of a client identifier (which
// may be an API key) that's safe to put in a span. "" stays "".
func HashClientID(id string) string {
	if id == "" {
		return ""
	}
	mac := hmac.New(sha256.New, hashKey)
	mac.Write([]byte(id))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

// ErrorType classifies a transport error into a low-cardinality,
// secret-free value for the error.type attribute. Raw error strings
// aren't used because they can contain the request URL, query string
// included. Classification is by error type and errno rather than by
// message, since operating systems localise their messages.
func ErrorType(err error) string {
	var (
		netErr     net.Error
		dnsErr     *net.DNSError
		errno      syscall.Errno
		verifyErr  *tls.CertificateVerificationError
		recordErr  tls.RecordHeaderError
		unknownCA  x509.UnknownAuthorityError
		hostErr    x509.HostnameError
		invalidErr x509.CertificateInvalidError
	)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "timeout"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.As(err, &dnsErr):
		return "dns"
	case errors.As(err, &verifyErr), errors.As(err, &recordErr), errors.As(err, &unknownCA),
		errors.As(err, &hostErr), errors.As(err, &invalidErr):
		return "tls"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "connection_closed"
	case errors.As(err, &errno):
		switch errno {
		case syscall.ECONNREFUSED, wsaECONNREFUSED:
			return "connection_refused"
		case syscall.ECONNRESET, wsaECONNRESET:
			return "connection_closed"
		}
	}
	return "other"
}

// Winsock's errno values, which syscall doesn't map onto ECONNREFUSED /
// ECONNRESET. They can't collide with Unix errnos, which are all small.
const (
	wsaECONNREFUSED syscall.Errno = 10061
	wsaECONNRESET   syscall.Errno = 10054
)

// standardMethods are the methods recorded as-is; anything else is
// "_OTHER", as the HTTP semantic conventions require, so a client can't
// stuff arbitrary text into spans through the method.
var standardMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodPatch: true, http.MethodDelete: true, http.MethodConnect: true,
	http.MethodOptions: true, http.MethodTrace: true,
}

// Method returns the value for the http.request.method attribute.
func Method(m string) string {
	if standardMethods[m] {
		return m
	}
	return "_OTHER"
}
