package proxy

import (
	"net/http"

	"go.opentelemetry.io/otel/trace"

	"gatekeeper/internal/middleware"
	"gatekeeper/internal/quota"
	"gatekeeper/internal/tracing"
	"gatekeeper/internal/websocket"
)

// WithQuota makes the router enforce usage quotas with e; nil, the
// default, enforces none.
func WithQuota(e *quota.Engine) Option {
	return func(r *Router) { r.quota = e }
}

// checkQuota checks req against the quotas covering rt. It runs after
// validation, so an invalid request never uses quota, and before a
// traffic split variant is picked, a fault decided, the cache consulted,
// or a backend tried, so a refused one does none of that.
//
// ok is false when the request was answered: 429 for an exceeded quota,
// 503 when the store failed with on_store_error fail_closed. Otherwise
// the returned writer adds the X-Quota-* headers and settle, called once
// the request is done, counts it if it went through.
func (r *Router) checkQuota(rt *route, w http.ResponseWriter, req *http.Request) (http.ResponseWriter, *http.Request, func(), bool) {
	client := quota.Identify(req, r.apiKeyHeader)
	qreq := quota.Request{Route: rt.label, Method: req.Method, WebSocket: websocket.IsUpgrade(req)}
	if rt.grpc != nil {
		qreq.GRPCMethod = req.URL.Path
	}
	_, span := tracing.Start(req.Context(), tracing.SpanQuota, trace.WithAttributes(tracing.AttrHTTPRoute.String(rt.label)))
	d, err := r.quota.Check(req.Context(), qreq, client)
	if err != nil {
		span.SetAttributes(tracing.AttrQuotaStoreError.Bool(true))
		refuse := r.quota.StoreError("check", client, err)
		if refuse {
			tracing.Fail(span, "quota store unavailable")
			span.End()
			http.Error(w, "quota service unavailable", http.StatusServiceUnavailable)
			return w, req, nil, false
		}
		span.End()
		return w, req, func() {}, true
	}
	if d == nil {
		span.End()
		return w, req, func() {}, true
	}
	span.SetAttributes(d.SpanAttributes()...)
	headers := r.quota.Config().HeadersEnabled()
	if !d.Allowed() {
		tracing.Fail(span, "quota exceeded")
		span.End()
		r.quota.Refused(d)
		if headers {
			quota.SetHeaders(w.Header(), d, false)
		}
		websocket.RecordRejectionFor(req, r.metrics, websocket.RejectQuota)
		quota.WriteExceeded(w, d, middleware.IsGRPCCall(req.Context()))
		return w, req, nil, false
	}
	span.End()

	u := r.quota.Track(d)
	req = req.WithContext(quota.WithUsage(req.Context(), u))
	qw := &quotaWriter{ResponseWriter: w, usage: u, engine: r.quota, headers: headers}
	// Set now, assuming the request counts, for a WebSocket's 101, which
	// bypasses WriteHeader; WriteHeader corrects them for a response
	// that turns out not to count.
	qw.setHeaders(true)
	settle := func() { r.settleQuota(req, u, qw.finalStatus()) }
	return qw, req, settle, true
}

// settleQuota counts the request u follows, answered with status, if it
// uses quota.
func (r *Router) settleQuota(req *http.Request, u *quota.Usage, status int) {
	if _, err := u.Settle(req.Context(), status); err != nil {
		r.quota.StoreError("commit", u.Decision().Client, err)
	}
}

// quotaWriter adds the X-Quota-* headers as the response's status is
// written, once it's known whether the request counts.
type quotaWriter struct {
	http.ResponseWriter
	usage   *quota.Usage
	engine  *quota.Engine
	headers bool
	status  int
	// grpcStatus, set by the gRPC relay, is a call's HTTP-equivalent
	// status: every call is HTTP 200, success or not.
	grpcStatus int
}

func (w *quotaWriter) setHeaders(counted bool) {
	if !w.headers {
		return
	}
	d := w.usage.Decision()
	quota.SetHeaders(w.Header(), d, counted)
	w.engine.SetWarning(w.Header(), d, counted)
}

func (w *quotaWriter) WriteHeader(status int) {
	if w.status == 0 && status >= http.StatusOK {
		w.status = status
		w.setHeaders(w.usage.Counts(status))
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *quotaWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func (w *quotaWriter) Flush() {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap lets http.ResponseController reach the underlying writer, for
// a WebSocket's hijack and a gRPC call's deadlines.
func (w *quotaWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// finalStatus is what the request is judged by: a gRPC call's status as
// HTTP, otherwise the status written.
func (w *quotaWriter) finalStatus() int {
	if w.grpcStatus != 0 {
		return w.grpcStatus
	}
	return w.status
}

// quotaWriterOf finds the quotaWriter under w, if there's one: a split
// route's variant recorder wraps it.
func quotaWriterOf(w http.ResponseWriter) *quotaWriter {
	for w != nil {
		if qw, ok := w.(*quotaWriter); ok {
			return qw
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		w = u.Unwrap()
	}
	return nil
}
