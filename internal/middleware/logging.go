package middleware

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"

	"gatekeeper/internal/grpcwire"
)

// statusRecorder wraps a ResponseWriter to capture the status code
// written by downstream handlers, since http.ResponseWriter doesn't
// expose it directly.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// Hijack lets a WebSocket upgrade take over the connection through the
// recorder, and logs the request as 101 Switching Protocols when it does.
func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(r.ResponseWriter).Hijack()
	if err == nil {
		r.status = http.StatusSwitchingProtocols
	}
	return conn, brw, err
}

// Unwrap lets http.ResponseController reach the underlying writer, so a
// streamed response can be flushed, and its deadlines changed, through
// the logger.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// RequestLogger logs one line per request: method, path, status,
// duration, and remote address — plus trace_id=<id> when the request is
// being traced, so a log line leads straight to its trace, and
// variant=<name> when a split route served it from a variant, and
// fault=<faults> when a fault was injected into it (fault=delay,abort),
// and validation=<result> when it failed OpenAPI validation
// (validation=rejected, or validation=report_only when it was forwarded
// anyway), and auth=<reason> when an introspected token was refused
// (auth=inactive, auth=insufficient_scope, ...), and
// grpc_status=<code> for a gRPC call (grpc_status=OK,
// grpc_status=RESOURCE_EXHAUSTED, ...) — whether the backend answered it
// or the gateway refused it — and encoding=<coding> when the gateway
// compressed the response (encoding=gzip, encoding=br). Only names and
// codes are logged: never a
// message payload, and never a metadata value. A
// proxied WebSocket connection is logged once it closes, as status 101
// with the connection's whole lifetime as its duration; a request whose
// connection was reset by an injected fault is logged with "reset" for
// its status.
func RequestLogger(logger *log.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			notes := &logNotes{}
			r = r.WithContext(context.WithValue(r.Context(), logNotesKey{}, notes))

			next.ServeHTTP(rec, r)

			status := strconv.Itoa(rec.status)
			if notes.reset.Load() {
				status = "reset"
			}
			line := fmt.Sprintf("%s %s %s %s %s", r.Method, r.URL.Path, status, time.Since(start), r.RemoteAddr)
			if sc := trace.SpanContextFromContext(r.Context()); sc.HasTraceID() {
				line += " trace_id=" + sc.TraceID().String()
			}
			if v := notes.variant.Load(); v != nil {
				line += " variant=" + *v
			}
			if f := notes.fault.Load(); f != nil {
				line += " fault=" + *f
			}
			if v := notes.validation.Load(); v != nil {
				line += " validation=" + *v
			}
			if a := notes.auth.Load(); a != nil {
				line += " auth=" + *a
			}
			if e := notes.encoding.Load(); e != nil {
				line += " encoding=" + *e
			}
			if m := notes.mirrored.Load(); m != nil {
				line += " mirrored=" + strconv.FormatBool(*m)
			}
			if IsGRPCCall(r.Context()) && !notes.reset.Load() {
				code := grpcwire.FromHTTPStatus(rec.status)
				if c := notes.grpcStatus.Load(); c != nil {
					code = *c
				} else if rec.status == http.StatusOK {
					code = codes.OK
				}
				line += " grpc_status=" + grpcwire.CodeName(code)
			}
			logger.Print(line)
		})
	}
}

// logNotes is what handlers further down tell RequestLogger to add to a
// request's log line.
type logNotes struct {
	variant    atomic.Pointer[string]
	fault      atomic.Pointer[string]
	validation atomic.Pointer[string]
	auth       atomic.Pointer[string]
	encoding   atomic.Pointer[string]
	mirrored   atomic.Pointer[bool]
	grpcStatus atomic.Pointer[codes.Code]
	reset      atomic.Bool
}

type logNotesKey struct{}

// NoteVariant records the traffic split variant serving the request, for
// its log line. Without RequestLogger in the chain it does nothing.
func NoteVariant(ctx context.Context, variant string) {
	if n, ok := ctx.Value(logNotesKey{}).(*logNotes); ok {
		n.variant.Store(&variant)
	}
}

// NoteFault records the faults injected into the request ("delay",
// "abort,delay", ...), for its log line. Without RequestLogger in the
// chain it does nothing.
func NoteFault(ctx context.Context, faults string) {
	if n, ok := ctx.Value(logNotesKey{}).(*logNotes); ok {
		n.fault.Store(&faults)
	}
}

// NoteValidation records what OpenAPI validation made of an invalid
// request ("rejected", "report_only"), for its log line. Without
// RequestLogger in the chain it does nothing.
func NoteValidation(ctx context.Context, result string) {
	if n, ok := ctx.Value(logNotesKey{}).(*logNotes); ok {
		n.validation.Store(&result)
	}
}

// NoteAuthRefusal records why an introspected token was refused, for
// the request's log line. Without RequestLogger in the chain it does
// nothing.
func NoteAuthRefusal(ctx context.Context, reason string) {
	if n, ok := ctx.Value(logNotesKey{}).(*logNotes); ok {
		n.auth.Store(&reason)
	}
}

// NoteEncoding records the content coding the gateway compressed the
// response with ("gzip", "br"), for the request's log line. Without
// RequestLogger in the chain it does nothing.
func NoteEncoding(ctx context.Context, encoding string) {
	if n, ok := ctx.Value(logNotesKey{}).(*logNotes); ok {
		n.encoding.Store(&encoding)
	}
}

// NoteMirrored records, on a route with mirroring enabled, whether a
// copy of the request was queued for a shadow backend, for its log line.
// Without RequestLogger in the chain it does nothing.
func NoteMirrored(ctx context.Context, mirrored bool) {
	if n, ok := ctx.Value(logNotesKey{}).(*logNotes); ok {
		n.mirrored.Store(&mirrored)
	}
}

// NoteConnectionReset records that the request's client connection was
// reset rather than answered, for its log line.
func NoteConnectionReset(ctx context.Context) {
	if n, ok := ctx.Value(logNotesKey{}).(*logNotes); ok {
		n.reset.Store(true)
	}
}

// NoteGRPCStatus records the status a gRPC call ended with, for its log
// line. Without RequestLogger in the chain it does nothing.
func NoteGRPCStatus(ctx context.Context, code codes.Code) {
	if n, ok := ctx.Value(logNotesKey{}).(*logNotes); ok {
		n.grpcStatus.Store(&code)
	}
}
