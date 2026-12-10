package proxy

import (
	"context"

	"io"
	"log"
	"net/http"
	"net/url"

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

	// headersSent is set once the response headers went to the client:
	// from then on a status can only be sent as trailers.
	headersSent bool
}

// serveGRPC relays a gRPC call to one of rt's backends. The call has been
// through the whole middleware chain by now (access control, auth, rate
// limiting: one token per call). Its messages are relayed as opaque
// bytes; the gateway never needs the .proto. Whatever goes wrong on the
// gateway's side is answered as a gRPC status, never as an HTTP error.
func (r *Router) serveGRPC(w http.ResponseWriter, req *http.Request, rt *route) {
	c := &grpcCall{r: r, rt: rt, w: w, req: req}
	c.serve()
}

func (c *grpcCall) serve() {
	b, err := c.rt.pool.Pick(c.req, nil, nil)
	if err != nil {
		c.fail(codes.Unavailable, "no healthy backend available")
		return
	}
	resp, err := b.Settings().Transport.RoundTrip(c.outgoing(c.req.Context(), b, c.req.Body))
	if err != nil {
		log.Printf("proxy: gRPC backend %s unreachable for %s: %v", b.Label(), c.req.URL.Path, err)
		c.fail(codes.Unavailable, "backend unavailable")
		return
	}
	defer resp.Body.Close()
	c.relayResponse(resp)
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

// relayResponse sends the backend's response to the client: headers,
// messages, then trailers.
func (c *grpcCall) relayResponse(resp *http.Response) {
	dst := c.w.Header()
	for k, v := range resp.Header {
		dst[k] = v
	}
	c.w.WriteHeader(http.StatusOK)
	c.headersSent = true
	if _, err := io.Copy(c.w, resp.Body); err != nil {
		c.fail(codes.Unavailable, "backend stream failed")
		return
	}
	for k, v := range resp.Trailer {
		dst[http.TrailerPrefix+k] = v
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
