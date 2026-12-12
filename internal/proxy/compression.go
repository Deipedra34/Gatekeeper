package proxy

import (
	"net/http"
	"slices"

	"gatekeeper/internal/compression"
	"gatekeeper/internal/config"
	"gatekeeper/internal/fault"
	"gatekeeper/internal/grpcwire"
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
