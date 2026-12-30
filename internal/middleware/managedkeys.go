package middleware

import (
	"context"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"gatekeeper/internal/apikeys"
	"gatekeeper/internal/config"
)

// KeyVerifier checks managed API keys; *apikeys.Service is one.
type KeyVerifier interface {
	Verify(ctx context.Context, req apikeys.Request) apikeys.Result
}

// WithManagedKeys has api_key and either routes accept managed keys from
// v besides the ones in auth.api_keys, which are checked first. routeFor
// names a request's route, for the keys' scopes.
func WithManagedKeys(v KeyVerifier, routeFor func(*http.Request) (string, bool)) AuthOption {
	return func(o *authOptions) { o.keys, o.keyRoute = v, routeFor }
}

// KeyExpiresSoonHeader tells a client its managed key is about to
// expire, and when (RFC 3339).
const KeyExpiresSoonHeader = "X-Key-Expires-Soon"

// WithKeyExpiryWarning sets KeyExpiresSoonHeader on responses to managed
// keys that expire within window. 0 means never.
func WithKeyExpiryWarning(window time.Duration) AuthOption {
	return func(o *authOptions) { o.keyExpiryWarning = window }
}

// managedKey authenticates r by the managed key in header. tried is
// false when there's nothing to check.
//
// Whatever is wrong with a key, the answer is the one a key that doesn't
// exist gets, down to the body; only the holder of a good secret can get
// a 403, for using it on the wrong route or from the wrong address.
func (o *authOptions) managedKey(r *http.Request, header string) (out authOutcome, tried bool) {
	key := r.Header.Get(header)
	if o.keys == nil || key == "" {
		return authOutcome{}, false
	}
	route, _ := o.keyRoute(r)
	res := o.keys.Verify(r.Context(), apikeys.Request{Key: key, IP: peerAddr(r), Route: route, Method: r.Method})
	out = authOutcome{method: config.AuthModeAPIKey, reason: string(res.Reason)}
	if res.Key != nil {
		out.keyID = res.Key.ID
	}
	switch {
	case res.OK():
		out.ok = true
		if at := res.Key.ExpiresAt; at != nil && time.Until(*at) <= o.keyExpiryWarning {
			out.respond = http.Header{KeyExpiresSoonHeader: {at.UTC().Format(time.RFC3339)}}
		}
		out.id = Identity{Method: config.AuthModeAPIKey, Client: res.Key.Owner, Tier: res.Key.Tier, KeyID: res.Key.ID}
	case res.Forbidden():
		out.final = true
		out.reject = func(w http.ResponseWriter) {
			http.Error(w, "this API key may not be used for this request", http.StatusForbidden)
		}
	case res.Reason == apikeys.ReasonRateLimited:
		out.final = true
		out.reject = func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(res.RetryAfter.Seconds()))))
			http.Error(w, "too many invalid API keys from this address", http.StatusTooManyRequests)
		}
	default:
		out.reject = plainUnauthorized("invalid or missing API key")
	}
	return out, true
}

// peerAddr is the address a key is used from: the one access control
// resolved (which honours trusted proxies) when it's on, otherwise the
// connection's peer. Never a client's own X-Forwarded-For, which would
// get it past allowed_cidrs.
func peerAddr(r *http.Request) netip.Addr {
	if addr, ok := ClientAddrFrom(r.Context()); ok {
		return addr
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, _ := netip.ParseAddr(host)
	return addr.Unmap()
}

// OwnerPrefix starts the client identity of a managed key's owner in rate
// limits, quotas, metrics, and the admin API.
const OwnerPrefix = "owner:"

// ClientID is the client an identity stands for: "owner:<owner>" for a
// managed key, so an owner's keys share limits and rotating one resets
// nothing, and "jwt:", "mtls:", or "introspection:" and the id for the
// other credentials that name a client. ok is false for an API key from
// the config, which only has the key itself.
func (id Identity) ClientID() (client string, ok bool) {
	if id.Client == "" {
		return "", false
	}
	switch id.Method {
	case config.AuthModeAPIKey:
		return OwnerPrefix + id.Client, true
	case config.AuthModeJWT, config.AuthModeMTLS, config.AuthModeIntrospection:
		return id.Method + ":" + id.Client, true
	}
	return "", false
}
