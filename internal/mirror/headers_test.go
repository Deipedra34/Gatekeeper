package mirror

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

func clientHeaders() http.Header {
	return http.Header{
		"Authorization":        {"Bearer secret-token"},
		"Proxy-Authorization":  {"Basic Zm9vOmJhcg=="},
		"Cookie":               {"session=abc123"},
		"X-Api-Key":            {"demo-free-key"},
		"X-Custom-Key":         {"custom-api-key"},
		"X-Session-Id":         {"s-1"},
		"X-Amz-Security-Token": {"aws"},
		"X-Csrf-Token":         {"csrf"},
		"Accept":               {"application/json"},
		"Content-Type":         {"application/json"},
		"X-Request-Id":         {"req-1"},
		"X-Forwarded-For":      {"203.0.113.7"},
		"X-Tenant":             {"acme"},
		"Connection":           {"keep-alive"},
		"Content-Length":       {"12"},
		"X-Gatekeeper-Mirror":  {"forged"},
	}
}

func TestHeaderPolicy_StripsCredentialsByDefault(t *testing.T) {
	out := NewHeaderPolicy(nil, false, "X-Custom-Key").Copy(clientHeaders())
	for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "X-Custom-Key",
		"X-Session-Id", "X-Amz-Security-Token", "X-Csrf-Token"} {
		assert.Empty(t, out.Values(h), "%s is a credential", h)
	}
	for _, h := range []string{"Accept", "Content-Type", "X-Request-Id", "X-Forwarded-For", "X-Tenant"} {
		assert.Equal(t, clientHeaders().Values(h), out.Values(h), "%s is copied", h)
	}
	for _, h := range []string{"Connection", "Content-Length", "X-Gatekeeper-Mirror"} {
		assert.Empty(t, out.Values(h), "%s is never copied", h)
	}
}

func TestHeaderPolicy_ForwardCredentials(t *testing.T) {
	out := NewHeaderPolicy(nil, true, "X-Custom-Key").Copy(clientHeaders())
	assert.Equal(t, "Bearer secret-token", out.Get("Authorization"))
	assert.Equal(t, "session=abc123", out.Get("Cookie"))
	assert.Equal(t, "custom-api-key", out.Get("X-Custom-Key"))
	assert.Empty(t, out.Get("Connection"), "hop-by-hop headers stay out regardless")
}

func TestHeaderPolicy_ExcludeHeaders(t *testing.T) {
	out := NewHeaderPolicy([]string{"x-tenant", "Authorization"}, true).Copy(clientHeaders())
	assert.Empty(t, out.Get("X-Tenant"), "matched case-insensitively")
	assert.Empty(t, out.Get("Authorization"), "excluded even with forward_credentials")
	assert.Equal(t, "session=abc123", out.Get("Cookie"))
}

func TestHeaderPolicy_CopyIsIndependent(t *testing.T) {
	src := clientHeaders()
	out := NewHeaderPolicy(nil, false).Copy(src)
	out["Accept"][0] = "text/plain"
	out.Set("X-Tenant", "other")
	assert.Equal(t, "application/json", src.Get("Accept"), "the primary's headers are never touched")
	assert.Equal(t, "acme", src.Get("X-Tenant"))
	assert.Equal(t, "Bearer secret-token", src.Get("Authorization"), "stripping doesn't modify the source")
}

func TestIsCredentialHeader(t *testing.T) {
	for _, h := range []string{"authorization", "COOKIE", "X-Auth-Token", "X-Refresh-Token", "X-Client-Secret", "X-Signature"} {
		assert.True(t, IsCredentialHeader(h), h)
	}
	for _, h := range []string{"Accept", "X-Request-ID", "User-Agent", "X-Forwarded-Proto"} {
		assert.False(t, IsCredentialHeader(h), h)
	}
}
