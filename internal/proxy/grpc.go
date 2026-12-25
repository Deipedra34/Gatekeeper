package proxy

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"

	"gatekeeper/internal/config"
	"gatekeeper/internal/grpcwire"
	"gatekeeper/internal/lb"
	"gatekeeper/internal/middleware"
	"gatekeeper/internal/tracing"
)

// grpcCall is one gRPC call being relayed through a gRPC route.
type grpcCall struct {
	r   *Router
	rt  *route
	t   *retryTransport
	w   http.ResponseWriter
	req *http.Request

	// ctx is the call's context: the client's, ended early (with a cause
	// saying why) when the gateway ends the call.
	ctx    context.Context
	cancel context.CancelCauseFunc

	// backend is the one the call went to; reported is set once its
	// outcome was reported to the backend's health check.
	backend  *lb.Backend
	reported bool

	// method is the grpc.methods entry for the call; nil if none.
	method *grpcMethod

	// deadlineAt is when the call must be done by.
	deadlineAt time.Time

	// headersSent is set once the response headers went to the client:
	// from then on a status can only be sent as trailers.
	headersSent bool

	// Messages and bytes relayed: received from the client, sent to it.
	recvMsgs, sentMsgs   atomic.Int64
	recvBytes, sentBytes atomic.Int64

	// lastActive is when a message last crossed the call (unix nanos).
	lastActive atomic.Int64

	// status is the call's final status, once statusSet.
	status    codes.Code
	statusSet bool

	// service and method name the call ("echo.v1.Echo", "Say").
	service, methodName string

	// metrics are the call's metric series; nil without metrics.
	metrics *grpcCallMetrics

	// attempt numbers the call's backend attempts, and attemptSpan is the
	// current one's client span.
	attempt     int
	attemptSpan trace.Span
}

// errCallEnded is the cause a call's context gets when the relay is done
// with it.
var errCallEnded = errors.New("proxy: gRPC call ended")

// serveGRPC relays a gRPC call to one of rt's backends. The call has been
// through the whole middleware chain by now (access control, auth, rate
// limiting: one token per call). Its messages are relayed as opaque
// bytes, one at a time and in both directions at once, so unary,
// server-streaming, client-streaming, and bidirectional calls all work
// the same way, and the gateway never needs the .proto. Whatever goes
// wrong on the gateway's side is answered as a gRPC status, never as an
// HTTP error.
func (r *Router) serveGRPC(w http.ResponseWriter, req *http.Request, rt *route) {
	// Faults are decided once per call, like once per request on other
	// routes, and applied to its backend attempts (see roundTrip).
	if r.faults != nil {
		req = r.decideFault(rt, req)
	}
	ctx, cancel := context.WithCancelCause(req.Context())
	defer cancel(errCallEnded)
	c := &grpcCall{r: r, rt: rt, w: w, req: req, ctx: ctx, cancel: cancel,
		method: rt.grpc.override(req.URL.Path)}
	// The route's (or the split variant's) transport: its pool, breakers,
	// and retry policy.
	c.t = rt.proxy.Transport.(*retryTransport)
	c.service, c.methodName, _ = splitMethod(req.URL.Path)

	span := trace.SpanFromContext(req.Context())
	span.SetAttributes(c.rpcAttributes()...)
	defer func() {
		c.traceStatus(span)
		middleware.NoteGRPCStatus(req.Context(), c.status)
		if c.backend != nil {
			c.backend.RecordGRPCStatus(c.status)
		}
		// A split route's guardrails judge a variant by status: every
		// gRPC call is HTTP 200, so they get the call's gRPC status, as
		// HTTP, instead.
		if vr, ok := c.w.(*variantRecorder); ok && !vr.reset {
			vr.status = grpcwire.HTTPStatus(c.status)
		}
		// Quotas judge a call by its gRPC status too, so a failed call
		// counts only with count_failed_requests.
		if qw := quotaWriterOf(w); qw != nil {
			qw.grpcStatus = grpcwire.HTTPStatus(c.status)
		}
	}()

	// A call lives as long as its stream does: the server's read and
	// write timeouts, meant for ordinary requests, would cut a
	// long-lived stream off. The route's own limits apply instead.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	c.metricsStart(time.Now())
	defer c.metricsEnd()

	// Server reflection describes every service the backend has, so it
	// only gets through where the route allows it. Refused, it looks like
	// a server without reflection.
	if isReflection(c.service) && !rt.grpc.allowReflection {
		c.fail(codes.Unimplemented, "server reflection is not enabled on this route")
		return
	}

	release, err := r.grpcHub.admit(c, rt.label, grpcClientKey(req), rt.grpc.maxStreams, rt.grpc.maxStreamsPerClient)
	switch {
	case errors.Is(err, errShuttingDown):
		c.fail(codes.Unavailable, err.Error())
		return
	case err != nil:
		c.fail(codes.ResourceExhausted, err.Error())
		return
	}
	defer release()

	deadline, cause, err := c.deadline(time.Now())
	if err != nil {
		c.fail(codes.Internal, "malformed grpc-timeout")
		return
	}
	var stop context.CancelFunc
	c.ctx, stop = context.WithDeadlineCause(c.ctx, deadline, cause)
	defer stop()
	c.deadlineAt = deadline
	defer c.watchIdle(rt.grpc.idleTimeout)()

	c.serve()
}

// grpcClientKey identifies a call's client for the per-client stream
// limit the way the rate limiter identified it, falling back to its
// address.
func grpcClientKey(req *http.Request) string {
	if info, ok := middleware.ClientInfoFrom(req.Context()); ok && info.Label != "" {
		return info.Label
	}
	if addr, ok := middleware.ClientAddrFrom(req.Context()); ok {
		return addr.String()
	}
	return lb.ClientIP(req)
}

// Why a call's deadline passed: whichever of these came first.
var (
	errClientDeadline    = errors.New("deadline exceeded")
	errRouteTimeout      = errors.New("deadline exceeded: the gateway's timeout for this call passed")
	errMaxStreamDuration = errors.New("deadline exceeded: the call reached the gateway's max_stream_duration")
)

// deadline works out the call's deadline: the earliest of the client's
// (its grpc-timeout), the route's timeout, and max_stream_duration. The
// backend is told about it through grpc-timeout, so it can stop working
// on the call in time too.
func (c *grpcCall) deadline(now time.Time) (deadline time.Time, cause, err error) {
	deadline, cause = now.Add(c.rt.grpc.maxStreamDuration), errMaxStreamDuration
	if t := c.callTimeout(); t > 0 && now.Add(t).Before(deadline) {
		deadline, cause = now.Add(t), errRouteTimeout
	}
	if v := c.req.Header.Get(grpcwire.HeaderTimeout); v != "" {
		t, err := grpcwire.ParseTimeout(v)
		if err != nil {
			return time.Time{}, nil, err
		}
		if now.Add(t).Before(deadline) {
			deadline, cause = now.Add(t), errClientDeadline
		}
	}
	return deadline, cause, nil
}

// callTimeout is the gateway's timeout for this call, the method's
// override first; 0 for none.
func (c *grpcCall) callTimeout() time.Duration {
	if c.method != nil && c.method.timeout > 0 {
		return c.method.timeout
	}
	return c.rt.grpc.timeout
}

// messageRate is the call's limit on client messages per second, the
// method's override first; nil for none.
func (c *grpcCall) messageRate() *config.MessageRate {
	if c.method != nil && c.method.messageRate != nil {
		return c.method.messageRate
	}
	return c.rt.grpc.messageRate
}

// maxMessageBytes is the call's message size limit, the method's
// override first.
func (c *grpcCall) maxMessageBytes() int64 {
	if c.method != nil && c.method.maxMessage > 0 {
		return c.method.maxMessage
	}
	return c.rt.grpc.maxMessageBytes
}

// serve picks the call's backend and relays the call to it. A backend is
// picked per call, by the route's lb_strategy, and the call then stays on
// it for its whole life: every message of a stream goes to the same
// backend, which counts the call as in flight (least_connections sees
// it) until it ends.
//
// Each backend's circuit breaker admits the call or not: a call to a
// backend whose breaker is open goes to another one, and when every
// healthy backend's breaker is open the call fails fast with UNAVAILABLE
// without reaching any.
//
// Calls are never retried, with one exception: see serveRetrying.
func (c *grpcCall) serve() {
	if c.method != nil && c.method.retry && c.t.retry.MaxRetries > 0 {
		c.serveRetrying()
		return
	}
	c.serveOnce(c.req.Body)
}

// serveOnce relays the call to one backend, taking the client's messages
// from body.
func (c *grpcCall) serveOnce(body io.Reader) {
	b, ok := c.pick(nil, 1)
	if !ok {
		return
	}
	defer c.use(b)()

	// The client's messages go to the backend through a pipe, fed as they
	// arrive: the backend's response can start (and stream) before the
	// client has finished sending.
	pr, pw := io.Pipe()
	go c.relayRequest(pw, body)
	defer pr.Close()
	// The transport notices the call's end only when it next reads the
	// request: on a quiet stream that is never, so the read is ended for
	// it. The call then ends with the reason (idle, shut down, ...).
	stop := context.AfterFunc(c.ctx, func() { _ = pr.CloseWithError(context.Cause(c.ctx)) })
	defer stop()

	resp, err := c.roundTrip(b, pr)
	if err != nil {
		c.attemptFailed(b, err)
		return
	}
	defer resp.Body.Close()
	c.relayResponse(resp)
}

// pick chooses the backend for attempt, avoiding those already tried.
// When none can be had it answers the call and returns false.
func (c *grpcCall) pick(tried map[*lb.Backend]bool, attempt int) (*lb.Backend, bool) {
	b, err := c.t.pickBackend(c.req, tried, attempt)
	switch {
	case errors.Is(err, errCircuitOpen):
		c.t.recordCircuitRejection()
		c.fail(codes.Unavailable, "circuit breaker open: backend temporarily unavailable")
		return nil, false
	case err != nil:
		c.fail(codes.Unavailable, "no healthy backend available")
		return nil, false
	}
	return b, true
}

// use makes b the backend of the call's current attempt, counted in
// flight on it, and returns the function that ends the attempt.
func (c *grpcCall) use(b *lb.Backend) (done func()) {
	c.backend, c.reported = b, false
	release := b.Acquire()
	// A backend a reload removed drains: its calls get the route's
	// drain_timeout to finish, then end with UNAVAILABLE, and their
	// clients reconnect elsewhere.
	stopDrain := context.AfterFunc(b.Context(), func() { c.cancel(errBackendDrained) })
	return func() {
		stopDrain()
		release()
		c.releaseBreaker()
		if s := c.attemptSpan; s != nil {
			c.attemptSpan = nil
			if c.statusSet {
				s.SetAttributes(tracing.AttrRPCGRPCStatusCode.Int(int(c.status)))
			}
			s.End()
		}
	}
}

// roundTrip sends the call to b with body as its messages, in a
// backend.attempt client span that lasts as long as the attempt (see
// use) and whose trace context the backend gets in the call's metadata.
func (c *grpcCall) roundTrip(b *lb.Backend, body io.Reader) (*http.Response, error) {
	c.attempt++
	ctx, span := tracing.Start(c.ctx, tracing.SpanBackendAttempt,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(append(append(c.rpcAttributes(), backendAttrs(b)...),
			tracing.AttrHTTPRoute.String(c.rt.label),
			tracing.AttrAttempt.Int(c.attempt),
			tracing.AttrRetry.Bool(c.attempt > 1))...))
	c.attemptSpan = span
	out := c.outgoing(ctx, b, body)
	tracing.Inject(ctx, out.Header)
	// An injected fault takes the place of the backend's answer, just as
	// on other routes. One that doesn't count as a backend failure is
	// never reported to the circuit breaker or passive health check, and
	// injectUncounted has given back the breaker's admission itself.
	resp, injected, err := c.t.injectUncounted(out, b)
	if injected {
		c.reported = true
	} else {
		resp, err = c.t.roundTrip(out, b)
	}
	if err != nil {
		errType := tracing.ErrorType(err)
		span.SetAttributes(tracing.AttrErrorType.String(errType))
		tracing.Fail(span, errType)
	}
	return resp, err
}

// rpcAttributes are the RPC semantic-convention attributes of the call.
func (c *grpcCall) rpcAttributes() []attribute.KeyValue {
	return []attribute.KeyValue{
		tracing.AttrRPCSystem.String("grpc"),
		tracing.AttrRPCService.String(c.service),
		tracing.AttrRPCMethod.String(c.methodName),
	}
}

// traceStatus records the call's final status on span. Per the RPC
// semantic conventions, a server span is an error only for the codes
// that mean the server failed, not the client.
func (c *grpcCall) traceStatus(span trace.Span) {
	span.SetAttributes(tracing.AttrRPCGRPCStatusCode.Int(int(c.status)))
	if grpcwire.IsServerError(c.status) {
		tracing.Fail(span, grpcwire.CodeName(c.status))
	}
}

// attemptFailed answers the call after the attempt on b failed with err
// before the backend answered.
func (c *grpcCall) attemptFailed(b *lb.Backend, err error) {
	if cause := context.Cause(c.ctx); c.ctx.Err() != nil && !errors.Is(cause, errCallEnded) {
		c.end(cause)
		return
	}
	if errors.Is(err, errFaultReset) {
		// An injected connection reset: the client's stream is reset
		// instead of answered, as a dropped backend connection would
		// leave it.
		c.report(false)
		c.setStatus(codes.Unavailable)
		resetClient(c.w, c.req)
		return
	}
	code, msg := backendErrorStatus(err)
	log.Printf("proxy: gRPC backend %s failed %s before answering: %v", b.Label(), c.req.URL.Path, err)
	c.report(false)
	c.fail(code, msg)
}

// relayRequest copies the client's messages from src into pw until the
// client half-closes the stream, then closes pw so the backend sees the
// end of the stream too. A broken client stream ends the call.
func (c *grpcCall) relayRequest(pw *io.PipeWriter, src io.Reader) {
	bucket := newMessageBucket(c.messageRate(), time.Now())
	st, err := grpcwire.Relay(pw, src, grpcwire.RelayOptions{
		MaxMessageBytes: c.maxMessageBytes(),
		OnMessage: func(size int64) error {
			if bucket != nil && !bucket.allow(time.Now()) {
				return errMessageRate
			}
			c.touch()
			c.recvMsgs.Add(1)
			c.countMessage(false, size)
			return nil
		},
	})
	c.recvBytes.Add(st.Bytes)
	if err == nil {
		_ = pw.Close()
		return
	}
	_ = pw.CloseWithError(err)
	var we *grpcwire.WriteError
	if !errors.As(err, &we) { // a write error just means the backend is done
		c.cancel(err)
	}
}

// outgoing builds the request to b: the same method path and metadata,
// with body as its body. A body that can be closed is handed over as is:
// when the backend ends the call while the client's side is still open,
// the transport closes it to stop sending, which unblocks a read waiting
// on the client.
func (c *grpcCall) outgoing(ctx context.Context, b *lb.Backend, body io.Reader) *http.Request {
	rc, ok := body.(io.ReadCloser)
	if !ok {
		rc = io.NopCloser(body)
	}
	target := b.Target()
	u := &url.URL{Scheme: target.Scheme, Host: target.Host, Path: c.req.URL.Path, RawPath: c.req.URL.RawPath}
	out := (&http.Request{
		Method:     http.MethodPost,
		URL:        u,
		Host:       target.Host,
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
		Header:     forwardedMetadata(c.req.Header),
		Body:       rc,
	}).WithContext(ctx)
	// Required by gRPC: says the client understands trailers.
	out.Header.Set("Te", "trailers")
	// What is left of the call's deadline, however it was set.
	out.Header.Set(grpcwire.HeaderTimeout, grpcwire.FormatTimeout(time.Until(c.deadlineAt)))
	return out
}

// connectionHeaders describe one HTTP connection, not the call: they're
// never forwarded in either direction. (HTTP/2 forbids most of them
// anyway.)
var connectionHeaders = []string{
	"Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding",
	"Upgrade", "Te", "Trailer", "Content-Length",
}

// forwardedMetadata returns the call's metadata as the backend gets it:
// every header the client sent — custom metadata, binary (-bin) values,
// authorization, and the trace context included — minus the
// connection's own.
func forwardedMetadata(h http.Header) http.Header {
	out := h.Clone()
	for _, k := range connectionHeaders {
		delete(out, k)
	}
	return out
}

// relayResponse sends the backend's response to the client: headers at
// once, then each message as soon as it arrives, then the trailers. A
// trailers-only response (a status and no messages, as a backend answers
// an error) is passed on as one.
func (c *grpcCall) relayResponse(resp *http.Response) {
	if resp.StatusCode != http.StatusOK {
		// Not a gRPC answer at all: a proxy or load balancer in front of
		// the backend replied. The spec says how clients read those.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		c.report(resp.StatusCode < 500)
		msg := "backend answered HTTP " + strconv.Itoa(resp.StatusCode)
		if resp.Header.Get(FaultHeader) != "" {
			// An abort fault answered in the backend's place.
			msg = "fault injected: HTTP " + strconv.Itoa(resp.StatusCode)
		}
		c.fail(fromBackendHTTPStatus(resp.StatusCode), msg)
		return
	}
	if !grpcwire.IsGRPCContentType(resp.Header.Get(grpcwire.HeaderContentType)) {
		c.report(false)
		c.fail(codes.Unknown, "backend sent a response that is not gRPC")
		return
	}
	c.report(!backendFailed(resp.Header.Get(grpcwire.HeaderStatus)))
	dst := c.w.Header()
	copyMetadata(dst, resp.Header)
	if resp.Header.Get(grpcwire.HeaderStatus) != "" {
		// Trailers-only: written, not flushed, and the handler returns
		// with no body, so the client gets a single HEADERS frame that
		// ends the stream, as the backend sent it.
		c.w.WriteHeader(http.StatusOK)
		c.headersSent = true
		c.setStatusFrom(resp.Header)
		return
	}
	c.w.WriteHeader(http.StatusOK)
	c.headersSent = true
	rc := http.NewResponseController(c.w)
	_ = rc.Flush()

	st, err := grpcwire.Relay(c.w, resp.Body, grpcwire.RelayOptions{
		MaxMessageBytes: c.maxMessageBytes(),
		OnMessage: func(size int64) error {
			c.touch()
			c.sentMsgs.Add(1)
			c.countMessage(true, size)
			return nil
		},
		Flush: rc.Flush,
	})
	c.sentBytes.Add(st.Bytes)
	if err != nil {
		c.endWith(err)
		return
	}
	if resp.Trailer.Get(grpcwire.HeaderStatus) == "" {
		c.fail(codes.Internal, "backend ended the stream without a grpc-status")
		return
	}
	for k, v := range resp.Trailer {
		if len(v) > 0 {
			dst[http.TrailerPrefix+k] = v
		}
	}
	c.setStatusFrom(resp.Trailer)
}

// setStatus records the status the call ended with, for its span, metrics,
// and log line; the first one recorded stands.
func (c *grpcCall) setStatus(code codes.Code) {
	if !c.statusSet {
		c.status, c.statusSet = code, true
	}
}

// setStatusFrom records the grpc-status a backend sent in h.
func (c *grpcCall) setStatusFrom(h http.Header) {
	if code, ok := grpcwire.ParseCode(h.Get(grpcwire.HeaderStatus)); ok {
		c.setStatus(code)
		return
	}
	c.setStatus(codes.Unknown)
}

// copyMetadata copies a backend's response metadata to dst, minus the
// connection's own headers.
func copyMetadata(dst, src http.Header) {
	for k, v := range src {
		dst[k] = v
	}
	for _, k := range connectionHeaders {
		delete(dst, k)
	}
}

// fromBackendHTTPStatus is how gRPC clients read an HTTP status that
// isn't 200, per the gRPC spec's HTTP-to-gRPC mapping.
func fromBackendHTTPStatus(status int) codes.Code {
	switch status {
	case http.StatusBadRequest:
		return codes.Internal
	case http.StatusUnauthorized:
		return codes.Unauthenticated
	case http.StatusForbidden:
		return codes.PermissionDenied
	case http.StatusNotFound:
		return codes.Unimplemented
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return codes.Unavailable
	default:
		return codes.Unknown
	}
}

// errBackendDrained ends the calls still running on a backend whose
// drain timeout ran out after a reload removed it.
var errBackendDrained = errors.New("backend removed from the route")

// backendFailed reports whether a backend's response status (empty for
// a normal response with messages to come) says the backend itself is in
// trouble: UNAVAILABLE, INTERNAL, or DATA_LOSS before it sent anything.
// Application errors (NOT_FOUND, INVALID_ARGUMENT, ...) don't.
func backendFailed(status string) bool {
	if status == "" {
		return false
	}
	code, _ := grpcwire.ParseCode(status)
	return code == codes.Unavailable || code == codes.Internal || code == codes.DataLoss
}

// report records with the call's backend whether it answered: once per
// call, as soon as its response starts. A stream that went on to run for
// an hour was a success the moment the backend took it, so long-lived
// streams never count against a backend, and a client cancelling never
// counts at all.
func (c *grpcCall) report(success bool) {
	if c.reported || c.backend == nil {
		return
	}
	c.reported = true
	// Fed to the circuit breaker (which admitted the call) and the
	// passive health check alike.
	c.t.report(c.backend, success)
}

// releaseBreaker gives back the circuit breaker's admission of a call
// whose outcome was never reported, because the client went away (or
// the gateway ended the call) before the backend answered.
func (c *grpcCall) releaseBreaker() {
	if c.reported || c.backend == nil {
		return
	}
	if cb := c.backend.Breaker(); cb != nil {
		cb.Release()
	}
}

// endWith ends the call after the response relay failed with err.
func (c *grpcCall) endWith(err error) {
	if cause := context.Cause(c.ctx); c.ctx.Err() != nil && !errors.Is(cause, errCallEnded) {
		c.end(cause)
		return
	}
	var tooLarge *grpcwire.MessageTooLargeError
	var we *grpcwire.WriteError
	switch {
	case errors.As(err, &tooLarge):
		c.fail(codes.ResourceExhausted, "response message larger than the gateway allows")
	case errors.As(err, &we):
		// The client went away while a message was on its way: there's
		// no one left to tell, and the backend call ends with ctx.
		c.cancel(context.Canceled)
		c.fail(codes.Canceled, "client went away")
	default:
		code, msg := backendErrorStatus(err)
		c.fail(code, msg)
	}
}

// backendErrorStatus is the status a client gets when the backend's side
// of a call broke: the gRPC spec's mapping for an HTTP/2 RST_STREAM
// error code (CANCEL is CANCELLED, REFUSED_STREAM UNAVAILABLE, ...),
// and UNAVAILABLE for a connection that failed or went away.
func backendErrorStatus(err error) (codes.Code, string) {
	msg := err.Error()
	// net/http doesn't export its HTTP/2 stream error type, but its text
	// ("stream error: stream ID 3; CANCEL; received from peer") has been
	// stable for as long as HTTP/2 support has existed.
	if strings.Contains(msg, "stream error:") {
		switch {
		case strings.Contains(msg, "; CANCEL"):
			return codes.Canceled, "backend cancelled the call"
		case strings.Contains(msg, "; REFUSED_STREAM"):
			return codes.Unavailable, "backend refused the call"
		case strings.Contains(msg, "; ENHANCE_YOUR_CALM"):
			return codes.ResourceExhausted, "backend is overloaded"
		case strings.Contains(msg, "; INADEQUATE_SECURITY"):
			return codes.PermissionDenied, "backend refused the connection's security"
		default:
			return codes.Internal, "backend reset the call"
		}
	}
	return codes.Unavailable, "backend unavailable"
}

// end ends the call for cause, the reason its context was cancelled.
func (c *grpcCall) end(cause error) {
	if c.req.Context().Err() != nil {
		// The client cancelled (or reset) the call; the backend's half
		// went with it, through the context. Nothing reaches the client
		// now, but the status is still logged and counted.
		c.fail(codes.Canceled, "call cancelled by the client")
		return
	}
	var tooLarge *grpcwire.MessageTooLargeError
	switch {
	case errors.As(cause, &tooLarge):
		c.fail(codes.ResourceExhausted, "request message larger than the gateway allows")
	case errors.Is(cause, errBackendDrained), errors.Is(cause, errShuttingDown):
		c.fail(codes.Unavailable, cause.Error())
	case errors.Is(cause, errMessageRate):
		c.fail(codes.ResourceExhausted, errMessageRate.Error())
	case errors.Is(cause, errClientDeadline), errors.Is(cause, errRouteTimeout), errors.Is(cause, errMaxStreamDuration),
		errors.Is(cause, errStreamIdle):
		c.fail(codes.DeadlineExceeded, cause.Error())
	case errors.Is(cause, context.Canceled):
		c.fail(codes.Canceled, "call cancelled by the client")
	default:
		c.fail(codes.Unavailable, "client stream failed")
	}
}

// fail ends the call with code: as a trailers-only response if nothing
// has been sent yet, as trailers otherwise.
func (c *grpcCall) fail(code codes.Code, msg string) {
	c.setStatus(code)
	if c.headersSent {
		grpcwire.SetTrailerStatus(c.w.Header(), code, msg)
		return
	}
	grpcwire.WriteTrailersOnly(c.w, code, msg)
	c.headersSent = true
}
