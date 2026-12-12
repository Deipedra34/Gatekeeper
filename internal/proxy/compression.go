package proxy

import (
	"net/http"
	"slices"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"gatekeeper/internal/compression"
	"gatekeeper/internal/config"
	"gatekeeper/internal/fault"
	"gatekeeper/internal/grpcwire"
	"gatekeeper/internal/middleware"
	"gatekeeper/internal/tracing"
	"gatekeeper/internal/websocket"
)

// newCompressionPolicy compiles rt's response compression; nil when it
// has none, which leaves the route's responses exactly as before.
func (r *Router) newCompressionPolicy(rt config.Route) *compression.Policy {
	if !rt.CompressionEnabled() {
		return nil
	}
	return compression.NewPolicy(*rt.Compression, compression.WithAPIKeyHeader(r.apiKeyHeader))
}

// compressWriter wraps w to compress the response to req, if rt
// compresses responses at all. It's applied outside the route's response
// transform, so the backend's response is compressed after its headers
// are rewritten, and outside the cache, so the cache stores responses
// uncompressed. Never for a WebSocket upgrade (the connection is
// hijacked), a gRPC request (gRPC compresses its own messages, and a
// gRPC route never gets here), the metrics endpoint, or the usual health
// check paths, which probes read as they are. The caller must Close the
// writer it gets once the response is complete.
func (r *Router) compressWriter(rt *route, w http.ResponseWriter, req *http.Request) (*compression.Writer, http.ResponseWriter) {
	if rt.compression == nil || websocket.IsUpgrade(req) || grpcwire.IsGRPC(req) {
		return nil, w
	}
	path := req.URL.Path
	if (r.metricsPath != "" && path == r.metricsPath) || slices.Contains(fault.BuiltinExemptPaths, path) {
		return nil, w
	}
	cw := rt.compression.NewWriter(w, req)
	return cw, cw
}

// maxDecompressedBytes is rt's request body inflation limit; 0 when it
// doesn't inflate request bodies.
func maxDecompressedBytes(rt config.Route) int64 {
	if !rt.RequestDecompressionEnabled() {
		return 0
	}
	return rt.Compression.MaxDecompressedBytes
}

// decompressRequest inflates a gzip request body on a route with
// decompress_requests, before validation and everything after it see the
// body. ok is false when it answered the request itself: 415 for an
// encoding other than gzip (naming the one it accepts, as RFC 7694
// asks), 413 for a body that inflates past max_decompressed_bytes, 400
// for one that isn't valid gzip.
func (r *Router) decompressRequest(rt *route, w http.ResponseWriter, req *http.Request) (*http.Request, bool) {
	out, err := compression.DecompressRequest(req, rt.maxDecompressed)
	if err == nil {
		return out, true
	}
	status := compression.StatusFor(err)
	if status == http.StatusUnsupportedMediaType {
		w.Header().Set("Accept-Encoding", "gzip")
	}
	http.Error(w, err.Error(), status)
	return nil, false
}

// identityFromBackend asks the backend for an uncompressed response on a
// route that compresses responses itself: the gateway, not the backend,
// then decides each client's encoding, and what the response cache
// stores is always the uncompressed body, valid for every client
// whatever its Accept-Encoding (see docs/adr for the trade-off). The
// client's own Accept-Encoding stays with the client.
func identityFromBackend(rt *route, req *http.Request) *http.Request {
	if rt.compression == nil || req.Header.Get("Accept-Encoding") == "identity" {
		return req
	}
	out := req.Clone(req.Context())
	out.Header.Set("Accept-Encoding", "identity")
	return out
}

// encodedResponse reports whether a backend response carries a content
// coding. On a compressing route, the cache never stores one: the backend
// ignored the request for identity, and replaying its encoding to clients
// that may not accept it would break them.
func encodedResponse(h http.Header) bool {
	ce := h.Get("Content-Encoding")
	return ce != "" && ce != "identity"
}

// recordCompression reports what became of a response on a compressing
// route: in the compression metrics, and on the request's server span.
func (r *Router) recordCompression(rt *route, req *http.Request, res compression.Result) {
	if m := r.metrics; m != nil {
		if res.Compressed() {
			m.CompressionResponses.WithLabelValues(rt.label, res.Encoding).Inc()
			m.CompressionBytesIn.WithLabelValues(rt.label, res.Encoding).Add(float64(res.BytesIn))
			m.CompressionBytesOut.WithLabelValues(rt.label, res.Encoding).Add(float64(res.BytesOut))
			m.CompressionRatio.WithLabelValues(rt.label, res.Encoding).Observe(res.Ratio())
			m.CompressionDuration.WithLabelValues(rt.label, res.Encoding).Observe(res.Duration.Seconds())
		} else if res.SkipReason != "" {
			m.CompressionSkipped.WithLabelValues(rt.label, res.SkipReason).Inc()
		}
	}

	encoding := res.Encoding
	if encoding == "" {
		encoding = "identity"
	}
	attrs := []attribute.KeyValue{
		tracing.AttrResponseCompressed.Bool(res.Compressed()),
		tracing.AttrResponseEncoding.String(encoding),
	}
	if res.SkipReason != "" {
		attrs = append(attrs, tracing.AttrCompressionSkip.String(res.SkipReason))
	}
	trace.SpanFromContext(req.Context()).SetAttributes(attrs...)
	if res.Compressed() {
		middleware.NoteEncoding(req.Context(), res.Encoding)
	}
}
