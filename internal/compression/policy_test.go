package compression

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
)

// policyResult runs a JSON response to req through p.
func policyResult(t *testing.T, p *Policy, req *http.Request) (*httptest.ResponseRecorder, Result) {
	t.Helper()
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	cw := p.NewWriter(rec, req)
	jsonHandler(jsonBody, true, nil)(cw, req)
	require.NoError(t, cw.Close())
	return rec, cw.Result()
}

func TestPolicy_SkipPaths(t *testing.T) {
	p := testPolicy(func(c *config.RouteCompression) { c.SkipPaths = []string{"/api/account", "/api/tokens/"} })
	cases := map[string]bool{ // path -> compressed
		"/api/items":          true,
		"/api/account":        false,
		"/api/account/":       false,
		"/api/account/keys":   false,
		"/api/accounts":       true, // a different path that only shares the prefix
		"/api/tokens/new":     false,
		"/api/tokens":         true, // "/api/tokens/" covers what's below it only
		"/API/account":        true, // paths are case-sensitive
		"/other/api/account/": true,
	}
	for path, compressed := range cases {
		req := httptest.NewRequest(http.MethodGet, "http://gw"+path, nil)
		rec, res := policyResult(t, p, req)
		if compressed {
			assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"), path)
		} else {
			assert.Empty(t, rec.Header().Get("Content-Encoding"), path)
			assert.Equal(t, SkipPolicy, res.SkipReason, path)
			assert.Empty(t, rec.Header().Get("Vary"), path)
		}
	}
}

func TestPolicy_SkipWhenAuthenticated(t *testing.T) {
	p := testPolicy(func(c *config.RouteCompression) { c.SkipWhenAuthenticated = true })
	withCert := httptest.NewRequest(http.MethodGet, "/api/items", nil)
	withCert.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{}}}
	credentialed := map[string]*http.Request{
		"authorization": withHeader("Authorization", "Bearer abc"),
		"api key":       withHeader("X-API-Key", "key-1"),
		"cookie":        withHeader("Cookie", "session=abc"),
		"client cert":   withCert,
	}
	for name, req := range credentialed {
		rec, res := policyResult(t, p, req)
		assert.Empty(t, rec.Header().Get("Content-Encoding"), name)
		assert.Equal(t, SkipPolicy, res.SkipReason, name)
	}

	rec, _ := policyResult(t, p, httptest.NewRequest(http.MethodGet, "/api/items", nil))
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"), "an anonymous request is still compressed")

	tlsNoCert := httptest.NewRequest(http.MethodGet, "/api/items", nil)
	tlsNoCert.TLS = &tls.ConnectionState{}
	rec, _ = policyResult(t, p, tlsNoCert)
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"), "TLS alone isn't a credential")
}

func TestPolicy_CustomAPIKeyHeader(t *testing.T) {
	cfg := config.RouteCompression{Enabled: true, Algorithms: []string{"gzip"}, MinSizeBytes: 1024,
		ContentTypes: config.DefaultCompressionContentTypes, SkipWhenAuthenticated: true}
	p := NewPolicy(cfg, WithAPIKeyHeader("X-Gateway-Key"))
	rec, _ := policyResult(t, p, withHeader("X-Gateway-Key", "k"))
	assert.Empty(t, rec.Header().Get("Content-Encoding"))
	rec, _ = policyResult(t, p, withHeader("X-API-Key", "k"))
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"), "only the configured header names an API key")
}

func TestPolicy_AuthenticatedRequestsAreCompressedByDefault(t *testing.T) {
	rec, _ := policyResult(t, testPolicy(nil), withHeader("Authorization", "Bearer abc"))
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"), "skip_when_authenticated is opt-in")
}

func withHeader(name, value string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/api/items", nil)
	req.Header.Set(name, value)
	return req
}
