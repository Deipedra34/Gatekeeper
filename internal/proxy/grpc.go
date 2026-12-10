package proxy

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"

	"gatekeeper/internal/grpcwire"
	"gatekeeper/internal/lb"
)

// grpcCall is one gRPC call being relayed through a gRPC route.
type grpcCall struct {
	r   *Router
	rt  *route
	w   http.ResponseWriter
	req *http.Request

	// ctx is the call's context: the client's, ended early (with a cause
	// saying why) when the gateway ends the call.
	ctx    context.Context
	cancel context.CancelCauseFunc

	// headersSent is set once the response headers went to the client:
	// from then on a status can only be sent as trailers.
	headersSent bool

	// Messages and bytes relayed: received from the client, sent to it.
	recvMsgs, sentMsgs   atomic.Int64
	recvBytes, sentBytes atomic.Int64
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
	ctx, cancel := context.WithCancelCause(req.Context())
	defer cancel(errCallEnded)
	c := &grpcCall{r: r, rt: rt, w: w, req: req, ctx: ctx, cancel: cancel}

	// A call lives as long as its stream does: the server's read and
	// write timeouts, meant for ordinary requests, would cut a
	// long-lived stream off. The route's own limits apply instead.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	c.serve()
}

func (c *grpcCall) serve() {
	b, err := c.rt.pool.Pick(c.req, nil, nil)
	if err != nil {
		c.fail(codes.Unavailable, "no healthy backend available")
		return
	}

	// The client's messages go to the backend through a pipe, fed as they
	// arrive: the backend's response can start (and stream) before the
	// client has finished sending.
	pr, pw := io.Pipe()
	go c.relayRequest(pw)
	defer pr.Close()

	resp, err := b.Settings().Transport.RoundTrip(c.outgoing(c.ctx, b, pr))
	if err != nil {
		if cause := context.Cause(c.ctx); c.ctx.Err() != nil && !errors.Is(cause, errCallEnded) {
			c.end(cause)
			return
		}
		log.Printf("proxy: gRPC backend %s unreachable for %s: %v", b.Label(), c.req.URL.Path, err)
		c.fail(codes.Unavailable, "backend unavailable")
		return
	}
	defer resp.Body.Close()
	c.relayResponse(resp)
}

// relayRequest copies the client's messages into pw until the client
// half-closes the stream, then closes pw so the backend sees the end of
// the stream too. A broken client stream ends the call.
func (c *grpcCall) relayRequest(pw *io.PipeWriter) {
	st, err := grpcwire.Relay(pw, c.req.Body, grpcwire.RelayOptions{
		MaxMessageBytes: c.rt.grpc.maxMessageBytes,
		OnMessage: func(int64) error {
			c.recvMsgs.Add(1)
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
// with body as its body.
func (c *grpcCall) outgoing(ctx context.Context, b *lb.Backend, body io.Reader) *http.Request {
	target := b.Target()
	u := &url.URL{Scheme: target.Scheme, Host: target.Host, Path: c.req.URL.Path, RawPath: c.req.URL.RawPath}
	out := (&http.Request{
		Method:     http.MethodPost,
		URL:        u,
		Host:       target.Host,
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
		Header:     c.req.Header.Clone(),
		Body:       io.NopCloser(body),
	}).WithContext(ctx)
	out.Header.Set("Te", "trailers")
	return out
}

// relayResponse sends the backend's response to the client: headers at
// once, then each message as soon as it arrives, then the trailers.
func (c *grpcCall) relayResponse(resp *http.Response) {
	dst := c.w.Header()
	for k, v := range resp.Header {
		dst[k] = v
	}
	c.w.WriteHeader(http.StatusOK)
	c.headersSent = true
	rc := http.NewResponseController(c.w)
	_ = rc.Flush()

	st, err := grpcwire.Relay(c.w, resp.Body, grpcwire.RelayOptions{
		MaxMessageBytes: c.rt.grpc.maxMessageBytes,
		OnMessage: func(int64) error {
			c.sentMsgs.Add(1)
			return nil
		},
		Flush: rc.Flush,
	})
	c.sentBytes.Add(st.Bytes)
	if err != nil {
		c.endWith(err)
		return
	}
	for k, v := range resp.Trailer {
		dst[http.TrailerPrefix+k] = v
	}
}

// endWith ends the call after the response relay failed with err.
func (c *grpcCall) endWith(err error) {
	if cause := context.Cause(c.ctx); c.ctx.Err() != nil && !errors.Is(cause, errCallEnded) {
		c.end(cause)
		return
	}
	var tooLarge *grpcwire.MessageTooLargeError
	switch {
	case errors.As(err, &tooLarge):
		c.fail(codes.ResourceExhausted, "response message larger than the gateway allows")
	default:
		c.fail(codes.Unavailable, "backend stream failed")
	}
}

// end ends the call for cause, the reason its context was cancelled.
func (c *grpcCall) end(cause error) {
	var tooLarge *grpcwire.MessageTooLargeError
	switch {
	case errors.As(cause, &tooLarge):
		c.fail(codes.ResourceExhausted, "request message larger than the gateway allows")
	case errors.Is(cause, context.Canceled):
		c.fail(codes.Canceled, "call cancelled by the client")
	default:
		c.fail(codes.Unavailable, "client stream failed")
	}
}

// fail ends the call with code: as a trailers-only response if nothing
// has been sent yet, as trailers otherwise.
func (c *grpcCall) fail(code codes.Code, msg string) {
	if c.headersSent {
		grpcwire.SetTrailerStatus(c.w.Header(), code, msg)
		return
	}
	grpcwire.WriteTrailersOnly(c.w, code, msg)
	c.headersSent = true
}
