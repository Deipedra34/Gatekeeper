package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// compressionRoute is a "/api" route with a compression block, indented
// to match.
func compressionRoute(block string) string {
	return `
routes:
  - path_prefix: "/api"
    target: "http://localhost:9000"
    compression:
` + block
}

func TestCompression_LeftOutByDefault(t *testing.T) {
	cfg, err := loadYAML(t, minimalRoutes)
	require.NoError(t, err)
	rt := cfg.Routes[0]
	assert.Nil(t, rt.Compression, "a route without the section has none")
	assert.False(t, rt.CompressionEnabled())
	assert.False(t, rt.RequestDecompressionEnabled())

	out, err := yaml.Marshal(rt)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "compression", "nothing shows up in a rendered route without it")
}

func TestCompression_Defaults(t *testing.T) {
	cfg, err := loadYAML(t, compressionRoute(`
      enabled: true
`))
	require.NoError(t, err)
	rt := cfg.Routes[0]
	c := rt.Compression
	require.NotNil(t, c)
	assert.True(t, rt.CompressionEnabled())
	assert.False(t, rt.RequestDecompressionEnabled(), "request decompression is a separate opt-in")
	assert.Equal(t, []string{"br", "gzip"}, c.Algorithms)
	assert.Equal(t, 1024, c.MinSizeBytes)
	assert.Equal(t, 6, c.Level.GzipLevel())
	assert.Equal(t, 4, c.Level.BrotliLevel())
	assert.Equal(t, DefaultCompressionContentTypes, c.ContentTypes)
	assert.False(t, c.SkipWhenAuthenticated)
	assert.Empty(t, c.SkipPaths)
	assert.EqualValues(t, 10<<20, c.MaxDecompressedBytes)
}

func TestCompression_DisabledSectionStaysOff(t *testing.T) {
	cfg, err := loadYAML(t, compressionRoute(`
      enabled: false
`))
	require.NoError(t, err)
	assert.False(t, cfg.Routes[0].CompressionEnabled())
}

func TestCompression_AllSettings(t *testing.T) {
	cfg, err := loadYAML(t, compressionRoute(`
      enabled: true
      algorithms: [gzip]
      min_size_bytes: 256
      level:
        gzip: 9
        br: 0
      content_types: [application/json, "text/*", "application/*+xml"]
      skip_when_authenticated: true
      skip_paths: [/api/account]
      decompress_requests: true
      max_decompressed_bytes: 1048576
`))
	require.NoError(t, err)
	rt := cfg.Routes[0]
	c := rt.Compression
	assert.Equal(t, []string{"gzip"}, c.Algorithms)
	assert.Equal(t, 256, c.MinSizeBytes)
	assert.Equal(t, 9, c.Level.GzipLevel())
	assert.Equal(t, 0, c.Level.BrotliLevel(), "brotli level 0 is a real level, not unset")
	assert.Equal(t, []string{"application/json", "text/*", "application/*+xml"}, c.ContentTypes)
	assert.True(t, c.SkipWhenAuthenticated)
	assert.Equal(t, []string{"/api/account"}, c.SkipPaths)
	assert.True(t, rt.RequestDecompressionEnabled())
	assert.EqualValues(t, 1<<20, c.MaxDecompressedBytes)
}

func TestCompression_DecompressRequestsAlone(t *testing.T) {
	cfg, err := loadYAML(t, compressionRoute(`
      decompress_requests: true
`))
	require.NoError(t, err)
	assert.False(t, cfg.Routes[0].CompressionEnabled())
	assert.True(t, cfg.Routes[0].RequestDecompressionEnabled())
}

func TestCompression_Invalid(t *testing.T) {
	cases := map[string]struct{ block, want string }{
		"unknown algorithm":       {"      algorithms: [deflate]\n", `algorithms[0] must be "br" or "gzip"`},
		"duplicate algorithm":     {"      algorithms: [gzip, gzip]\n", "listed twice"},
		"negative min size":       {"      min_size_bytes: -1\n", "min_size_bytes must be between 0 and 1048576"},
		"huge min size":           {"      min_size_bytes: 2097152\n", "min_size_bytes must be between 0 and 1048576"},
		"gzip level too low":      {"      level: {gzip: 0}\n", "level.gzip must be between 1 and 9"},
		"gzip level too high":     {"      level: {gzip: 10}\n", "level.gzip must be between 1 and 9"},
		"brotli level too high":   {"      level: {br: 12}\n", "level.br must be between 0 and 11"},
		"bad content type":        {"      content_types: [json]\n", "content_types[0]"},
		"upper-case content type": {"      content_types: [Application/JSON]\n", "lower-case"},
		"content type parameters": {"      content_types: [\"text/html; charset=utf-8\"]\n", "content_types[0]"},
		"wildcard type":           {"      content_types: [\"*/*\"]\n", "content_types[0]"},
		"bad suffix pattern":      {"      content_types: [\"application/*json\"]\n", "content_types[0]"},
		"relative skip path":      {"      skip_paths: [account]\n", "skip_paths[0] must start with /"},
		"negative max inflate":    {"      max_decompressed_bytes: -5\n", "max_decompressed_bytes must be between 1 and"},
		"huge max inflate":        {"      max_decompressed_bytes: 2147483648\n", "max_decompressed_bytes must be between 1 and"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadYAML(t, compressionRoute("      enabled: true\n"+tc.block))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "routes[0].compression")
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestCompression_ValidContentTypePatterns(t *testing.T) {
	for _, p := range []string{"application/json", "text/*", "application/*+json", "image/svg+xml", "application/vnd.api+json"} {
		assert.NoError(t, validateContentTypePattern(p), p)
	}
}

func TestCompression_RefusedOnGRPCRoutes(t *testing.T) {
	_, err := loadYAML(t, grpcRouteYAML("https://localhost:50051", "", `    compression:
      enabled: true`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not apply to gRPC routes")

	_, err = loadYAML(t, grpcRouteYAML("https://localhost:50051", "", `    compression:
      decompress_requests: true`))
	require.Error(t, err)

	_, err = loadYAML(t, grpcRouteYAML("https://localhost:50051", "", `    compression:
      enabled: false`))
	require.NoError(t, err, "a disabled section on a gRPC route is harmless")
}
