package quota

import (
	"net"
	"net/http"
	"strings"

	"gatekeeper/internal/config"
	"gatekeeper/internal/middleware"
)

// Client is who a request's quota is counted for.
type Client struct {
	// ID names the client in counters and the admin API, never with a
	// secret in it: "jwt:<id>", "mtls:<id>", or "introspection:<id>" for
	// a client the auth middleware identified, "key:<fingerprint>" for a
	// valid API key, and otherwise the client's IP address.
	ID string
	// Tier is the rate-limit tier the request was checked against.
	Tier string
}

// Identify works out r's quota client from what the middleware chain
// recorded on it. Only credentials auth verified count: with auth off, an
// X-API-Key header proves nothing, so a client sending a different one
// each time can't get a fresh quota with every request; it's counted by
// its address instead. That address is the one access control resolved
// (the peer, or what a trusted proxy reports) when it's on, and the
// connection's peer otherwise; never a client-supplied
// X-Forwarded-For.
func Identify(r *http.Request, apiKeyHeader string) Client {
	c := Client{Tier: "default"}
	if info, ok := middleware.ClientInfoFrom(r.Context()); ok && info.Tier != "" {
		c.Tier = info.Tier
	}
	if id, ok := middleware.IdentityFrom(r.Context()); ok {
		switch {
		case id.Client != "" && (id.Method == config.AuthModeJWT || id.Method == config.AuthModeMTLS || id.Method == config.AuthModeIntrospection):
			c.ID = id.Method + ":" + id.Client
			return c
		case id.Method == config.AuthModeAPIKey:
			if key := r.Header.Get(apiKeyHeader); key != "" {
				c.ID = middleware.APIKeyFingerprint(key)
				return c
			}
		}
	}
	c.ID = clientAddr(r)
	return c
}

func clientAddr(r *http.Request) string {
	if addr, ok := middleware.ClientAddrFrom(r.Context()); ok {
		return addr.String()
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return strings.Trim(host, "[]")
}

// OverrideClient is the client a quotas.overrides entry names, in the
// form Identify gives: its API key fingerprinted, its other identities
// prefixed with their auth method.
func OverrideClient(o config.QuotaOverride) string {
	switch {
	case o.APIKey != "":
		return middleware.APIKeyFingerprint(o.APIKey)
	case o.JWTSubject != "":
		return config.AuthModeJWT + ":" + o.JWTSubject
	case o.CertCN != "":
		return config.AuthModeMTLS + ":" + o.CertCN
	case o.IntrospectionIdentity != "":
		return config.AuthModeIntrospection + ":" + o.IntrospectionIdentity
	}
	return o.Client
}
