package compression

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gatekeeper/internal/config"
)

// Policy is a route's compression section, compiled: which algorithms it
// may use and at which levels. It's built once per config and shared by
// every request on the route.
type Policy struct {
	algorithms []string
	levels     map[string]int
	minSize    int64
	types      typeMatcher

	skipPaths             []string
	skipWhenAuthenticated bool
	apiKeyHeader          string
}

// PolicyOption customises a Policy.
type PolicyOption func(*Policy)

// WithAPIKeyHeader names the header API keys arrive in, for
// skip_when_authenticated (X-API-Key unless set).
func WithAPIKeyHeader(name string) PolicyOption {
	return func(p *Policy) {
		if name != "" {
			p.apiKeyHeader = name
		}
	}
}

// NewPolicy compiles a route's compression section, which must already
// have been validated.
func NewPolicy(cfg config.RouteCompression, opts ...PolicyOption) *Policy {
	p := &Policy{
		algorithms: append([]string(nil), cfg.Algorithms...),
		levels: map[string]int{
			config.CompressionGzip:   cfg.Level.GzipLevel(),
			config.CompressionBrotli: cfg.Level.BrotliLevel(),
		},
		minSize: int64(cfg.MinSizeBytes),
		types:   newTypeMatcher(cfg.ContentTypes),

		skipPaths:             append([]string(nil), cfg.SkipPaths...),
		skipWhenAuthenticated: cfg.SkipWhenAuthenticated,
		apiKeyHeader:          "X-API-Key",
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// excluded reports whether req's response must never be compressed: its
// path is under one of skip_paths, or, with skip_when_authenticated, it
// carries credentials. Both guard against BREACH, which needs a secret
// and attacker-controlled input in the same compressed body.
func (p *Policy) excluded(req *http.Request) bool {
	for _, prefix := range p.skipPaths {
		if pathUnder(req.URL.Path, prefix) {
			return true
		}
	}
	return p.skipWhenAuthenticated && authenticated(req, p.apiKeyHeader)
}

// pathUnder reports whether path is prefix or below it: "/account"
// covers "/account" and "/account/keys" but not "/accounts".
func pathUnder(path, prefix string) bool {
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	return len(path) == len(prefix) || strings.HasSuffix(prefix, "/") || path[len(prefix)] == '/'
}

// authenticated reports whether req carries credentials: an
// Authorization header, an API key, a cookie (a session, typically), or
// a client certificate.
func authenticated(req *http.Request, apiKeyHeader string) bool {
	if req.Header.Get("Authorization") != "" || req.Header.Get(apiKeyHeader) != "" || req.Header.Get("Cookie") != "" {
		return true
	}
	return req.TLS != nil && len(req.TLS.PeerCertificates) > 0
}

// Result is what became of one response.
type Result struct {
	// Encoding is the content coding the response was compressed with;
	// "" when it went out uncompressed.
	Encoding string
	// SkipReason says why a response wasn't compressed (one of the Skip*
	// constants); "" when it was.
	SkipReason string

	// For a compressed response: the body's size before (BytesIn) and
	// after (BytesOut) compression, and the time spent compressing it.
	BytesIn  int64
	BytesOut int64
	Duration time.Duration
}

// Ratio is BytesOut / BytesIn for a compressed response (0.25: a quarter
// of the original size); 0 when nothing was compressed.
func (r Result) Ratio() float64 {
	if r.BytesIn == 0 {
		return 0
	}
	return float64(r.BytesOut) / float64(r.BytesIn)
}

// Compressed reports whether the response was compressed.
func (r Result) Compressed() bool { return r.Encoding != "" }

// Reasons a response is left uncompressed.
const (
	// SkipClientNoSupport: the client accepts none of the route's
	// algorithms (or sent no Accept-Encoding).
	SkipClientNoSupport = "client_no_support"
	// SkipTooSmall: the body is smaller than min_size_bytes, where
	// compression saves too little to be worth it.
	SkipTooSmall = "too_small"
	// SkipType: the content type isn't on the allowlist, is missing, or
	// is already compressed (images, audio, video, archives, fonts).
	SkipType = "type"
	// SkipAlreadyEncoded: the backend already set a Content-Encoding.
	SkipAlreadyEncoded = "already_encoded"
	// SkipNoTransform: the backend sent Cache-Control: no-transform,
	// which forbids intermediaries from changing the body's encoding.
	SkipNoTransform = "no_transform"
	// SkipRange: a 206 Partial Content response (or one with a
	// Content-Range), whose byte ranges refer to the uncompressed body.
	SkipRange = "range"
	// SkipNoBody: a response without a body to compress: a HEAD
	// request's, 204 No Content, 304 Not Modified, or 101.
	SkipNoBody = "no_body"
	// SkipStreaming: a stream read as it arrives: Server-Sent Events, or
	// a body of unknown length the backend flushed before it reached
	// min_size_bytes. Holding it back to compress it would delay it.
	SkipStreaming = "streaming"
	// SkipPolicy: the route excludes the request, by skip_paths or
	// skip_when_authenticated.
	SkipPolicy = "policy"
)

// Writer states.
const (
	statePending     = iota // nothing decided: the headers haven't been written
	statePassthrough        // the response goes out as the backend sent it
	stateCompressing        // the body is compressed on its way out
	// stateBuffering: the body's length is unknown, so it's held back
	// until it reaches min_size_bytes (compressed) or ends first (sent
	// as it is). The buffer never grows past min_size_bytes.
	stateBuffering
)

// Writer is an http.ResponseWriter that compresses the response on its
// way to the client, if the policy and the client allow it. The decision
// is made once, when the response headers are written. Close must be
// called once the handler is done, to finish the compressed stream.
type Writer struct {
	w        http.ResponseWriter
	policy   *Policy
	encoding string // negotiated for this request; "" for none
	head     bool   // a HEAD request: headers only
	excluded bool   // the policy excludes the request

	state  int
	enc    Encoder
	out    countingWriter // the encoder's output, on its way to w
	result Result

	// code and buf are the status and body held back while buffering.
	code int
	buf  []byte
}

// NewWriter wraps w for a response to req.
func (p *Policy) NewWriter(w http.ResponseWriter, req *http.Request) *Writer {
	return &Writer{
		w:        w,
		policy:   p,
		encoding: Negotiate(p.algorithms, ParseAcceptEncoding(req.Header.Values("Accept-Encoding"))),
		head:     req.Method == http.MethodHead,
		excluded: p.excluded(req),
	}
}

// Header returns the response headers, shared with the wrapped writer.
func (cw *Writer) Header() http.Header { return cw.w.Header() }

// WriteHeader decides whether to compress the response, adjusts its
// headers to match, and writes them.
func (cw *Writer) WriteHeader(code int) {
	if cw.state != statePending {
		return
	}
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		// An informational response (103 Early Hints): sent on, and the
		// decision waits for the final one.
		cw.w.WriteHeader(code)
		return
	}
	if cw.excluded {
		cw.passthrough(code, SkipPolicy)
		return
	}
	h := cw.w.Header()
	if ce := strings.TrimSpace(h.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, codingIdentity) {
		cw.passthrough(code, SkipAlreadyEncoded)
		return
	}
	if code == http.StatusNotModified && cw.encoding != "" {
		// The client may be revalidating a compressed copy, whose ETag it
		// got weakened: keep the 304's validator and Vary consistent.
		addVary(h)
		weakenETag(h)
	}
	if cw.head || code == http.StatusNoContent || code == http.StatusNotModified || code == http.StatusSwitchingProtocols {
		cw.passthrough(code, SkipNoBody)
		return
	}
	mt := mediaType(h.Get("Content-Type"))
	if grpcType(mt) {
		// Even under an allowlist as broad as application/*.
		cw.passthrough(code, SkipType)
		return
	}
	if streamingType(mt) {
		cw.passthrough(code, SkipStreaming)
		return
	}
	if mt == "" || alreadyCompressed(mt) || !cw.policy.types.allows(mt) {
		cw.passthrough(code, SkipType)
		return
	}
	if hasNoTransform(h) {
		cw.passthrough(code, SkipNoTransform)
		return
	}
	if code == http.StatusPartialContent || h.Get("Content-Range") != "" {
		cw.passthrough(code, SkipRange)
		return
	}
	// From here on, whether the response is compressed depends on the
	// request's Accept-Encoding, which caches must know even when this
	// client gets it uncompressed.
	addVary(h)
	if cw.encoding == "" {
		cw.passthrough(code, SkipClientNoSupport)
		return
	}
	n, known := contentLength(cw.w.Header())
	if known && n < cw.policy.minSize {
		cw.passthrough(code, SkipTooSmall)
		return
	}
	if !known && cw.policy.minSize > 0 {
		cw.state, cw.code = stateBuffering, code
		return
	}
	cw.startCompressing(code)
}

// hasNoTransform reports whether Cache-Control carries no-transform.
func hasNoTransform(h http.Header) bool {
	for _, v := range h.Values("Cache-Control") {
		for _, directive := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(directive), "no-transform") {
				return true
			}
		}
	}
	return false
}

// contentLength is the response's declared Content-Length; known is
// false when it has none (or an invalid one).
func contentLength(h http.Header) (n int64, known bool) {
	v := h.Get("Content-Length")
	if v == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// passthrough sends the response as the backend wrote it.
func (cw *Writer) passthrough(code int, reason string) {
	cw.state = statePassthrough
	cw.result.SkipReason = reason
	cw.w.WriteHeader(code)
}

// startCompressing switches the response to the negotiated encoding: the
// body changes, so Content-Length no longer applies (the response is
// sent chunked, or with HTTP/2 framing), a strong ETag no longer
// describes its bytes, and caches must key it by Accept-Encoding.
func (cw *Writer) startCompressing(code int) {
	cw.out = countingWriter{w: cw.w}
	enc, err := NewEncoder(cw.encoding, cw.policy.levels[cw.encoding], &cw.out)
	if err != nil {
		cw.passthrough(code, SkipClientNoSupport)
		return
	}
	h := cw.w.Header()
	h.Set("Content-Encoding", cw.encoding)
	h.Del("Content-Length")
	addVary(h)
	weakenETag(h)
	cw.state = stateCompressing
	cw.enc = enc
	cw.result.Encoding = cw.encoding
	cw.w.WriteHeader(code)
}

// Write writes body bytes, compressing them if the response is
// compressed.
func (cw *Writer) Write(b []byte) (int, error) {
	if cw.state == statePending {
		cw.WriteHeader(http.StatusOK)
	}
	if cw.state == stateBuffering {
		if int64(len(cw.buf)+len(b)) < cw.policy.minSize {
			cw.buf = append(cw.buf, b...)
			return len(b), nil
		}
		// Big enough: compress what was held back, then carry on.
		cw.startCompressing(cw.code)
		if err := cw.writeBuffered(); err != nil {
			return 0, err
		}
	}
	if cw.state == stateCompressing {
		return cw.encode(b)
	}
	return cw.w.Write(b)
}

// encode compresses b, counting it and the time it takes.
func (cw *Writer) encode(b []byte) (int, error) {
	start := time.Now()
	n, err := cw.enc.Write(b)
	cw.result.Duration += time.Since(start)
	cw.result.BytesIn += int64(n)
	return n, err
}

// writeBuffered writes the body held back while buffering, through the
// encoder if the response is now compressed.
func (cw *Writer) writeBuffered() error {
	buf := cw.buf
	cw.buf = nil
	if len(buf) == 0 {
		return nil
	}
	var err error
	if cw.state == stateCompressing {
		_, err = cw.encode(buf)
	} else {
		_, err = cw.w.Write(buf)
	}
	return err
}

// endBuffering sends a held-back response uncompressed, for reason.
func (cw *Writer) endBuffering(reason string) error {
	cw.passthrough(cw.code, reason)
	return cw.writeBuffered()
}

// Flush sends everything written so far to the client, as a streaming
// handler expects: through the encoder's own flush when the response is
// compressed. A body still being held back (its length unknown, and
// still under min_size_bytes) is a stream the backend wants delivered
// now, so it goes out uncompressed, and so does the rest of it. A flush
// before any of the body has arrived holds nothing back yet and is put
// off until the body starts: httputil.ReverseProxy flushes the headers of
// every response of unknown length that way, stream or not.
func (cw *Writer) Flush() {
	_ = cw.FlushError()
}

// FlushError is Flush, reporting whether the flush failed; it's the
// method http.ResponseController looks for first.
func (cw *Writer) FlushError() error {
	if cw.state == statePending {
		cw.WriteHeader(http.StatusOK)
	}
	switch cw.state {
	case stateBuffering:
		if len(cw.buf) == 0 {
			return nil
		}
		if err := cw.endBuffering(SkipStreaming); err != nil {
			return err
		}
	case stateCompressing:
		start := time.Now()
		err := cw.enc.Flush()
		cw.result.Duration += time.Since(start)
		if err != nil {
			return err
		}
	}
	return http.NewResponseController(cw.w).Flush()
}

// Close finishes the response: the end of the compressed stream is
// written, and the encoder goes back to its pool. It doesn't close the
// wrapped writer.
func (cw *Writer) Close() error {
	if cw.state == stateBuffering {
		// The body ended before reaching min_size_bytes.
		return cw.endBuffering(SkipTooSmall)
	}
	if cw.state != stateCompressing {
		return nil
	}
	start := time.Now()
	err := cw.enc.Close()
	cw.result.Duration += time.Since(start)
	cw.result.BytesOut = cw.out.n
	Release(cw.encoding, cw.policy.levels[cw.encoding], cw.enc)
	cw.enc = nil
	cw.state = statePassthrough
	return err
}

// Discard abandons the response without writing anything more, for a
// client connection that's about to be reset; the encoder still goes
// back to its pool.
func (cw *Writer) Discard() {
	cw.buf = nil
	if cw.state == stateCompressing {
		cw.enc.Reset(io.Discard)
		Release(cw.encoding, cw.policy.levels[cw.encoding], cw.enc)
		cw.enc = nil
	}
	cw.state = statePassthrough
}

// Result is what became of the response; complete once Close has run.
func (cw *Writer) Result() Result { return cw.result }

// Unwrap lets http.ResponseController reach the wrapped writer, for
// deadlines and the like.
func (cw *Writer) Unwrap() http.ResponseWriter { return cw.w }

// countingWriter counts the bytes written through it.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n += int64(n)
	return n, err
}

var (
	_ io.WriteCloser = (*Writer)(nil)
	_ http.Flusher   = (*Writer)(nil)
)
