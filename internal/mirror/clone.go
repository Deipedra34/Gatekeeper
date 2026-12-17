package mirror

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
)

// Snapshot is what a mirrored request is built from: the request exactly
// as the gateway forwards it to the primary backend (transforms applied),
// copied once, before the primary's first attempt.
//
// It shares nothing the primary request can change: the URL and the
// headers are copies. The body is the primary's own retry buffer, which
// nothing ever writes to once it's read, so the mirror reads its own
// reader over the same bytes without copying them, and the primary's
// body is never read, consumed, or waited on for the mirror's sake.
type Snapshot struct {
	Method string
	// URL holds the forwarded path and query only; Request leaves
	// pointing it at a shadow backend to the caller.
	URL    *url.URL
	Host   string
	Header http.Header
	Body   []byte
}

// NewSnapshot copies req, whose body has already been read into body,
// keeping the headers policy allows.
func NewSnapshot(req *http.Request, body []byte, policy HeaderPolicy) *Snapshot {
	u := &url.URL{Path: req.URL.Path, RawPath: req.URL.RawPath, RawQuery: req.URL.RawQuery}
	return &Snapshot{
		Method: req.Method,
		URL:    u,
		Host:   req.Host,
		Header: policy.Copy(req.Header),
		Body:   body,
	}
}

// Request builds a mirrored request from s, under ctx, marked with the
// mirror headers and id. hostOverride, when set, replaces the Host
// header the primary backend got (the route's host_override). Each call
// returns a request of its own, with its own copy of the headers and its
// own body reader.
func (s *Snapshot) Request(ctx context.Context, id, hostOverride string) *http.Request {
	u := *s.URL
	req := (&http.Request{
		Method:     s.Method,
		URL:        &u,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     s.Header.Clone(),
		Host:       s.Host,
	}).WithContext(ctx)
	if req.Header == nil {
		req.Header = http.Header{}
	}
	if hostOverride != "" {
		req.Host = hostOverride
	}
	if len(s.Body) > 0 {
		body := s.Body
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
		req.ContentLength = int64(len(body))
	} else {
		req.Body = http.NoBody
	}
	if _, ok := req.Header["User-Agent"]; !ok {
		// As for the primary: don't let net/http add its own.
		req.Header.Set("User-Agent", "")
	}
	Mark(req.Header, id)
	return req
}

// BodyFits reports whether a request body may be mirrored under the
// route's max_body_bytes: neither its declared Content-Length nor the
// bytes actually read may exceed maxBytes. A body of unknown length
// (contentLength -1, chunked) is judged by what was read. A request that
// doesn't fit isn't mirrored at all — a truncated body would only make
// the shadow backend answer differently for the wrong reason.
func BodyFits(contentLength int64, body []byte, maxBytes int64) bool {
	if contentLength > maxBytes {
		return false
	}
	return int64(len(body)) <= maxBytes
}
