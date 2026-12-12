package config

import (
	"fmt"
	"mime"
	"strings"
)

// Compression algorithms, for RouteCompression.Algorithms. The names are
// the Content-Encoding tokens they produce.
const (
	CompressionGzip   = "gzip"
	CompressionBrotli = "br"
)

// Compression defaults, applied to a route's compression section when the
// setting is left out.
const (
	DefaultCompressionMinSizeBytes         = 1024
	DefaultCompressionGzipLevel            = 6
	DefaultCompressionBrotliLevel          = 4
	DefaultCompressionMaxDecompressedBytes = 10 << 20 // 10 MiB
)

// Bounds on the compression settings, so a typo can't make the gateway
// buffer or inflate without limit.
const (
	// maxCompressionMinSizeBytes caps min_size_bytes: a response of
	// unknown length is held in memory until it reaches that size.
	maxCompressionMinSizeBytes = 1 << 20 // 1 MiB
	// maxDecompressedBytes caps max_decompressed_bytes: an inflated
	// request body is held in memory in full.
	maxDecompressedBytes = 1 << 30 // 1 GiB

	minGzipLevel, maxGzipLevel     = 1, 9
	minBrotliLevel, maxBrotliLevel = 0, 11
)

// DefaultCompressionAlgorithms is the preference order used when a route
// leaves algorithms out: brotli first, since it compresses JSON and text
// noticeably better at a similar cost at its default level, then gzip,
// which every client supports.
var DefaultCompressionAlgorithms = []string{CompressionBrotli, CompressionGzip}

// DefaultCompressionContentTypes is the allowlist used when a route
// leaves content_types out: text formats that compress well. A trailing
// "/*" matches a whole type ("text/*"), and "+json" / "+xml" suffixes are
// matched by "application/*+json" and "application/*+xml".
var DefaultCompressionContentTypes = []string{
	"application/json",
	"application/*+json",
	"application/javascript",
	"application/xml",
	"application/*+xml",
	"text/*",
	"image/svg+xml",
}

// RouteCompression compresses a route's responses (gzip or brotli, as the
// client accepts) and, optionally, decompresses gzip request bodies. A
// route without this section, or with both enabled and
// decompress_requests false, is proxied exactly as before and pays
// nothing for it.
//
// Compressing responses that reflect user input next to a secret (a
// CSRF token, a session ID) in the same body exposes the route to BREACH:
// keep compression off for such routes, or exclude them with skip_paths
// or skip_when_authenticated.
type RouteCompression struct {
	// Enabled turns response compression on. Defaults to false.
	Enabled bool `yaml:"enabled"`

	// Algorithms lists the encodings the gateway may use, most preferred
	// first: "br" and "gzip". Among the ones a client accepts equally,
	// the earliest wins. Defaults to [br, gzip].
	Algorithms []string `yaml:"algorithms,omitempty"`

	// MinSizeBytes is the smallest body compressed; smaller ones go out
	// as they are. A body of unknown length is held back until it reaches
	// this size (or ends, or the backend flushes it). Defaults to 1024,
	// at most 1 MiB.
	MinSizeBytes int `yaml:"min_size_bytes,omitempty"`

	// Level sets each algorithm's compression level.
	Level CompressionLevels `yaml:"level,omitempty"`

	// ContentTypes is the allowlist of media types compressed. Types that
	// are already compressed (images other than SVG, audio, video,
	// archives, fonts) are never compressed, listed or not. Defaults to
	// DefaultCompressionContentTypes.
	ContentTypes []string `yaml:"content_types,omitempty"`

	// SkipWhenAuthenticated leaves the responses to requests that carry
	// credentials (an Authorization header, the API key header, a cookie,
	// or a client certificate) uncompressed, against BREACH. Defaults to
	// false.
	SkipWhenAuthenticated bool `yaml:"skip_when_authenticated,omitempty"`

	// SkipPaths lists path prefixes whose responses are never
	// compressed, for parts of the route that mix secrets with user input.
	SkipPaths []string `yaml:"skip_paths,omitempty"`

	// DecompressRequests accepts request bodies sent with
	// Content-Encoding: gzip and inflates them before validation and
	// forwarding. Other encodings get 415. Defaults to false: bodies are
	// forwarded as sent. Independent of Enabled.
	DecompressRequests bool `yaml:"decompress_requests,omitempty"`

	// MaxDecompressedBytes is the largest an inflated request body may
	// grow; a larger one is refused with 413, which defuses zip bombs.
	// Defaults to 10 MiB, at most 1 GiB.
	MaxDecompressedBytes int64 `yaml:"max_decompressed_bytes,omitempty"`
}

// CompressionLevels holds the compression level of each algorithm. Unset
// levels take the defaults: 6 for gzip (1-9) and 4 for brotli (0-11),
// both a good balance between CPU cost and size for API payloads.
type CompressionLevels struct {
	Gzip   *int `yaml:"gzip,omitempty"`
	Brotli *int `yaml:"br,omitempty"`
}

// GzipLevel is the gzip level, applying the default when unset.
func (l CompressionLevels) GzipLevel() int {
	if l.Gzip == nil {
		return DefaultCompressionGzipLevel
	}
	return *l.Gzip
}

// BrotliLevel is the brotli level, applying the default when unset.
func (l CompressionLevels) BrotliLevel() int {
	if l.Brotli == nil {
		return DefaultCompressionBrotliLevel
	}
	return *l.Brotli
}

// CompressionEnabled reports whether the route compresses responses.
func (r Route) CompressionEnabled() bool {
	return r.Compression != nil && r.Compression.Enabled
}

// RequestDecompressionEnabled reports whether the route inflates gzip
// request bodies.
func (r Route) RequestDecompressionEnabled() bool {
	return r.Compression != nil && r.Compression.DecompressRequests
}

func (c *Config) applyCompressionDefaults() {
	for i := range c.Routes {
		if comp := c.Routes[i].Compression; comp != nil {
			comp.applyDefaults()
		}
	}
}

func (c *RouteCompression) applyDefaults() {
	if len(c.Algorithms) == 0 {
		c.Algorithms = append([]string(nil), DefaultCompressionAlgorithms...)
	}
	if c.MinSizeBytes == 0 {
		c.MinSizeBytes = DefaultCompressionMinSizeBytes
	}
	if len(c.ContentTypes) == 0 {
		c.ContentTypes = append([]string(nil), DefaultCompressionContentTypes...)
	}
	if c.MaxDecompressedBytes == 0 {
		c.MaxDecompressedBytes = DefaultCompressionMaxDecompressedBytes
	}
}

func (c *Config) validateCompression() error {
	for i, rt := range c.Routes {
		comp := rt.Compression
		if comp == nil {
			continue
		}
		where := fmt.Sprintf("routes[%d].compression", i)
		if rt.GRPCEnabled() && (comp.Enabled || comp.DecompressRequests) {
			return fmt.Errorf("%s does not apply to gRPC routes, which use gRPC's own message compression; remove it or grpc.enabled", where)
		}
		if err := comp.validate(where); err != nil {
			return err
		}
	}
	return nil
}

func (c *RouteCompression) validate(where string) error {
	seen := map[string]bool{}
	for j, a := range c.Algorithms {
		switch a {
		case CompressionGzip, CompressionBrotli:
		default:
			return fmt.Errorf("%s.algorithms[%d] must be %q or %q, got %q", where, j, CompressionBrotli, CompressionGzip, a)
		}
		if seen[a] {
			return fmt.Errorf("%s.algorithms[%d]: %q is listed twice", where, j, a)
		}
		seen[a] = true
	}
	if c.MinSizeBytes < 0 || c.MinSizeBytes > maxCompressionMinSizeBytes {
		return fmt.Errorf("%s.min_size_bytes must be between 0 and %d", where, maxCompressionMinSizeBytes)
	}
	if l := c.Level.GzipLevel(); l < minGzipLevel || l > maxGzipLevel {
		return fmt.Errorf("%s.level.gzip must be between %d and %d, got %d", where, minGzipLevel, maxGzipLevel, l)
	}
	if l := c.Level.BrotliLevel(); l < minBrotliLevel || l > maxBrotliLevel {
		return fmt.Errorf("%s.level.br must be between %d and %d, got %d", where, minBrotliLevel, maxBrotliLevel, l)
	}
	for j, ct := range c.ContentTypes {
		if err := validateContentTypePattern(ct); err != nil {
			return fmt.Errorf("%s.content_types[%d]: %w", where, j, err)
		}
	}
	for j, p := range c.SkipPaths {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("%s.skip_paths[%d] must start with /, got %q", where, j, p)
		}
	}
	if c.MaxDecompressedBytes <= 0 || c.MaxDecompressedBytes > maxDecompressedBytes {
		return fmt.Errorf("%s.max_decompressed_bytes must be between 1 and %d", where, maxDecompressedBytes)
	}
	return nil
}

// validateContentTypePattern accepts a media type ("application/json"),
// a whole type ("text/*"), or a structured syntax suffix
// ("application/*+json"), without parameters.
func validateContentTypePattern(p string) error {
	if p == "" || p != strings.ToLower(strings.TrimSpace(p)) {
		return fmt.Errorf("%q must be a lower-case media type", p)
	}
	typ, sub, ok := strings.Cut(p, "/")
	if !ok || typ == "" || typ == "*" || sub == "" {
		return fmt.Errorf("%q must look like type/subtype, type/*, or type/*+suffix", p)
	}
	if strings.HasPrefix(sub, "*") {
		if sub == "*" || (strings.HasPrefix(sub, "*+") && len(sub) > 2 && !strings.Contains(sub[2:], "*")) {
			return nil
		}
		return fmt.Errorf("%q must look like type/subtype, type/*, or type/*+suffix", p)
	}
	if _, _, err := mime.ParseMediaType(p); err != nil || strings.Contains(p, ";") {
		return fmt.Errorf("%q is not a valid media type", p)
	}
	return nil
}
