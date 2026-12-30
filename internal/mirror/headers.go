package mirror

import (
	"net/http"
	"slices"
	"strings"

	"gatekeeper/internal/apikeys"
)

// credentialHeaders are stripped from mirrored requests unless the route
// sets forward_credentials: the standard ones, and the usual names APIs
// and proxies carry keys, tokens, sessions, and client certificates in.
var credentialHeaders = map[string]bool{
	"Authorization":           true,
	"Proxy-Authorization":     true,
	"Cookie":                  true,
	"Cookie2":                 true,
	"X-Api-Key":               true,
	"Api-Key":                 true,
	"X-Auth-Token":            true,
	"X-Access-Token":          true,
	"X-Amz-Security-Token":    true,
	"X-Csrf-Token":            true,
	"X-Xsrf-Token":            true,
	"X-Client-Cert":           true,
	"X-Ssl-Client-Cert":       true,
	"X-Forwarded-Client-Cert": true,
}

// credentialNameParts mark any other header as a credential: a header
// named like one is stripped too, which errs on the side of not handing
// a shadow backend something it could act as the client with.
var credentialNameParts = []string{"token", "secret", "password", "passwd", "apikey", "api-key", "session", "credential", "signature", "cookie"}

// hopHeaders apply to one connection only and are never copied. The
// reverse proxy has already removed them from what it forwards; this is
// a second line.
var hopHeaders = map[string]bool{
	"Connection":         true,
	"Proxy-Connection":   true,
	"Keep-Alive":         true,
	"Te":                 true,
	"Trailer":            true,
	"Transfer-Encoding":  true,
	"Upgrade":            true,
	"Proxy-Authenticate": true,
	"Http2-Settings":     true,
	"Content-Length":     true, // set from the body actually sent
	HeaderMirror:         true, // set by Mark
	HeaderMirrorID:       true,
}

// IsCredentialHeader reports whether name (any case) carries a
// credential by the rules above.
func IsCredentialHeader(name string) bool {
	if credentialHeaders[http.CanonicalHeaderKey(name)] {
		return true
	}
	lower := strings.ToLower(name)
	for _, p := range credentialNameParts {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// HeaderPolicy decides which of a forwarded request's headers a mirrored
// copy gets.
type HeaderPolicy struct {
	forwardCredentials bool
	// credentials are extra credential headers by canonical name: the
	// gateway's API key header, whatever it's called.
	credentials map[string]bool
	// exclude are the route's exclude_headers, by canonical name: never
	// copied, credentials forwarded or not.
	exclude map[string]bool
}

// NewHeaderPolicy returns the policy for a route: exclude are never
// copied, credentials are stripped unless forwardCredentials is set, and
// extraCredentials (the API key header, say) count as credentials too.
func NewHeaderPolicy(exclude []string, forwardCredentials bool, extraCredentials ...string) HeaderPolicy {
	p := HeaderPolicy{forwardCredentials: forwardCredentials, credentials: map[string]bool{}, exclude: map[string]bool{}}
	for _, h := range exclude {
		p.exclude[http.CanonicalHeaderKey(h)] = true
	}
	for _, h := range extraCredentials {
		if h != "" {
			p.credentials[http.CanonicalHeaderKey(h)] = true
		}
	}
	return p
}

// Copy returns the headers of src a mirrored request gets, as a new
// map: src itself is never modified, and the values are copied, so the
// primary request and its mirror share nothing.
func (p HeaderPolicy) Copy(src http.Header) http.Header {
	out := make(http.Header, len(src))
	for name, values := range src {
		if p.drop(name) || slices.ContainsFunc(values, holdsManagedKey) {
			continue
		}
		out[name] = append([]string(nil), values...)
	}
	return out
}

// holdsManagedKey reports whether a header value is a managed API key,
// bare or after a scheme such as Bearer. A shadow backend never gets one,
// whatever the header's called and even with forward_credentials.
func holdsManagedKey(v string) bool {
	return slices.ContainsFunc(strings.Fields(v), apikeys.LooksManaged)
}

func (p HeaderPolicy) drop(name string) bool {
	canonical := http.CanonicalHeaderKey(name)
	if hopHeaders[canonical] || p.exclude[canonical] {
		return true
	}
	if p.forwardCredentials {
		return false
	}
	return p.credentials[canonical] || IsCredentialHeader(canonical)
}
