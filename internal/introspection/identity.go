package introspection

import "gatekeeper/internal/config"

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
