package introspection

import (
	"net/http"
	"sort"

	"gatekeeper/internal/config"
)

// ReasonNoIdentity: the token is active but its response lacks the
// identity_field, so there's no client to rate limit it as.
const ReasonNoIdentity = "no_identity"

// Identity is who an introspected token belongs to, for rate limiting
// and later middleware.
type Identity struct {
	// Client is the identity_field's value (sub, client_id, or username).
	Client string
	// Tier is the tier the token maps to, or "" for the default; the
	// rate limiter falls back to default for a tier it doesn't know.
	Tier string
	// Scopes are the token's scopes.
	Scopes []string
}

// Identify works out who r's token belongs to. ok is false when the
// identity field is missing or empty: such a token is refused rather
// than given an anonymous, shared rate limit bucket.
func (in *Introspector) Identify(r *Response) (id Identity, ok bool) {
	return identify(in.cfg, r)
}

func identify(cfg config.IntrospectionConfig, r *Response) (Identity, bool) {
	var client string
	switch cfg.IdentityField {
	case config.IntrospectionIdentityClientID:
		client = r.ClientID
	case config.IntrospectionIdentityUsername:
		client = r.Username
	default:
		client = r.Subject
	}
	if client == "" {
		return Identity{}, false
	}
	return Identity{Client: client, Tier: tierOf(cfg, r), Scopes: r.Scopes()}, true
}

// tierOf is the tier_claim's value when the response has one, else the
// tier of the first tier_scopes entry whose scope the token carries,
// else "".
func tierOf(cfg config.IntrospectionConfig, r *Response) string {
	if cfg.TierClaim != "" {
		if tier, ok := r.Field(cfg.TierClaim); ok && tier != "" {
			return tier
		}
	}
	for _, ts := range cfg.TierScopes {
		if r.HasScope(ts.Scope) {
			return ts.Tier
		}
	}
	return ""
}

// maxForwardedValue bounds a forwarded claim's value.
const maxForwardedValue = 4096

// ForwardHeaders are the headers forward_claims forwards claims in,
// canonicalised: the ones a client's own copies are stripped of.
func (in *Introspector) ForwardHeaders() []string {
	out := make([]string, 0, len(in.cfg.ForwardClaims))
	for _, h := range in.cfg.ForwardClaims {
		out = append(out, http.CanonicalHeaderKey(h))
	}
	sort.Strings(out)
	return out
}

// Forwarded returns the headers to forward r's claims in, per
// forward_claims. A claim the response doesn't have is left out, and so
// is one whose value has a control character (which could split the
// header) or is longer than 4 KiB.
func (in *Introspector) Forwarded(r *Response) http.Header {
	if len(in.cfg.ForwardClaims) == 0 {
		return nil
	}
	h := http.Header{}
	for claim, header := range in.cfg.ForwardClaims {
		v, ok := r.Field(claim)
		if !ok || v == "" || len(v) > maxForwardedValue || hasControl(v) {
			continue
		}
		h.Set(header, v)
	}
	return h
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}
