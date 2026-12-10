package middleware

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"

	"gatekeeper/internal/grpcwire"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/tracing"
)

// maxGRPCErrorMessage bounds the grpc-message taken from an error body.
const maxGRPCErrorMessage = 512

type grpcCallKey struct{}

// IsGRPCCall reports whether the request carrying ctx is a gRPC call the
// gateway answers as gRPC (see GRPCErrors).
func IsGRPCCall(ctx context.Context) bool {
	v, _ := ctx.Value(grpcCallKey{}).(bool)
	return v
}

// GRPCErrors makes every error the gateway itself answers a gRPC call
// with a proper gRPC status instead of an HTTP error body. isGRPC decides
// which requests that applies to — normally the router's GRPCCallFor: a
// gRPC call on a gRPC route, or one no route matches. Other requests,
// gRPC-looking or not, pass through untouched, so routes without a grpc
// section behave exactly as before.
//
// An HTTP error written further down the chain — 403 from access
// control, 401 from auth, 429 from the rate limiter, 503 for no healthy
// backend — becomes a trailers-only response: HTTP 200, content-type
// application/grpc, grpc-status mapped from the HTTP status (see
// grpcwire.FromHTTPStatus), and the error text as grpc-message. Headers
// set along the way (Retry-After, X-RateLimit-*, WWW-Authenticate, the
// request ID) go out with it as response metadata. Responses that are
// already gRPC (the relay's own) pass through as written.
//
// It runs right inside the tracing handler, before access control, so
// even a blocked address gets a gRPC answer.
func GRPCErrors(isGRPC func(*http.Request) bool, opts ...GRPCErrorsOption) Middleware {
	var o grpcErrorsOptions
	for _, opt := range opts {
		opt(&o)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !grpcwire.IsGRPC(r) || isGRPC == nil || !isGRPC(r) {
				next.ServeHTTP(w, r)
				return
			}
			start := time.Now()
			service, method, _ := grpcwire.SplitMethod(r.URL.Path)
			span := trace.SpanFromContext(r.Context())
			span.SetAttributes(
				tracing.AttrRPCSystem.String("grpc"),
				tracing.AttrRPCService.String(service),
				tracing.AttrRPCMethod.String(method),
			)
			gw := &grpcErrorWriter{ResponseWriter: w}
			next.ServeHTTP(gw, r.WithContext(context.WithValue(r.Context(), grpcCallKey{}, true)))
			if code, ok := gw.finish(); ok {
				// A call the gateway refused never reached the relay,
				// which records the status of the others.
				span.SetAttributes(tracing.AttrRPCGRPCStatusCode.Int(int(code)))
				if grpcwire.IsServerError(code) {
					tracing.Fail(span, grpcwire.CodeName(code))
				}
				o.record(r, code, time.Since(start))
			}
		})
	}
}

// GRPCErrorsOption configures GRPCErrors.
type GRPCErrorsOption func(*grpcErrorsOptions)

type grpcErrorsOptions struct {
	metrics *metrics.Metrics
	labels  func(*http.Request) (route, service, method string)
}

// WithGRPCRefusalMetrics counts the calls the gateway refuses (access
// control, auth, the rate limiter, no route) in the gRPC request
// metrics, next to the calls the relay saw through. labels gives the
// route, service, and method labels for a call — normally the router's
// GRPCMetricLabels, so both kinds of call share their series.
func WithGRPCRefusalMetrics(m *metrics.Metrics, labels func(*http.Request) (route, service, method string)) GRPCErrorsOption {
	return func(o *grpcErrorsOptions) { o.metrics, o.labels = m, labels }
}

// record counts a refused call, when WithGRPCRefusalMetrics is set.
func (o *grpcErrorsOptions) record(r *http.Request, code codes.Code, took time.Duration) {
	if o.metrics == nil || o.labels == nil {
		return
	}
	route, service, method := o.labels(r)
	o.metrics.GRPCRequests.WithLabelValues(route, service, method, grpcwire.CodeName(code)).Inc()
	o.metrics.GRPCDuration.WithLabelValues(route, service, method).Observe(took.Seconds())
}

// grpcErrorWriter turns an HTTP error response into a trailers-only gRPC
// response, and passes a gRPC response through.
type grpcErrorWriter struct {
	http.ResponseWriter
	decided     bool
	intercepted bool
	status      int
	body        bytes.Buffer
}

func (w *grpcErrorWriter) WriteHeader(status int) {
	if w.decided {
		if !w.intercepted {
			w.ResponseWriter.WriteHeader(status)
		}
		return
	}
	if status < http.StatusOK {
		w.ResponseWriter.WriteHeader(status) // informational: not the answer
		return
	}
	w.decided = true
	if status == http.StatusOK || grpcwire.IsGRPCContentType(w.Header().Get(grpcwire.HeaderContentType)) {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.intercepted, w.status = true, status
}

func (w *grpcErrorWriter) Write(b []byte) (int, error) {
	if !w.decided {
		w.WriteHeader(http.StatusOK)
	}
	if !w.intercepted {
		return w.ResponseWriter.Write(b)
	}
	if room := maxGRPCErrorMessage - w.body.Len(); room > 0 {
		w.body.Write(b[:min(len(b), room)])
	}
	return len(b), nil
}

func (w *grpcErrorWriter) Flush() {
	if w.decided && !w.intercepted {
		_ = http.NewResponseController(w.ResponseWriter).Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *grpcErrorWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// finish writes the trailers-only response for an intercepted error,
// and returns its code; ok is false when nothing was intercepted.
func (w *grpcErrorWriter) finish() (code codes.Code, ok bool) {
	if !w.intercepted {
		return codes.OK, false
	}
	msg := strings.TrimSpace(w.body.String())
	if msg == "" {
		msg = http.StatusText(w.status)
	}
	code = grpcwire.FromHTTPStatus(w.status)
	grpcwire.WriteTrailersOnly(w.ResponseWriter, code, msg)
	return code, true
}
