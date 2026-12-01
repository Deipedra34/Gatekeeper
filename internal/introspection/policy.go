package introspection

import (
	"time"

	"gatekeeper/internal/config"
)

// Reasons a token is refused: the bounded "reason" of log lines and of
// gatekeeper_introspection auth failures. None is ever sent to the
// client, which only learns 401 or 403.
const (
	ReasonMissing           = "missing_token"
	ReasonInactive          = "inactive"
	ReasonExpired           = "expired"
	ReasonNotYetValid       = "not_yet_valid"
	ReasonWrongIssuer       = "wrong_issuer"
	ReasonWrongAudience     = "wrong_audience"
	ReasonInsufficientScope = "insufficient_scope"
)

// Policy is what a token must satisfy beyond being active.
type Policy struct {
	Issuer   string
	Audience string
	Scopes   []string
	Leeway   time.Duration
}

// PolicyFor is the policy cfg configures.
func PolicyFor(cfg config.IntrospectionConfig) Policy {
	return Policy{
		Issuer:   cfg.Issuer,
		Audience: cfg.RequiredAudience,
		Scopes:   append([]string(nil), cfg.RequiredScopes...),
		Leeway:   cfg.Leeway.Duration,
	}
}

// Check returns why r is refused at now, or "" when it's accepted. It's
// applied to every request — cached results included — so a reload that
// tightens the policy takes effect at once.
//
// The endpoint is the authority on whether a token is active, but exp
// and nbf are checked here too: a cached answer must not outlive the
// token, and an endpoint that says "active" about an expired token is
// not believed.
func (p Policy) Check(r *Response, now time.Time) string {
	if !r.Active {
		return ReasonInactive
	}
	if r.Expires != 0 && !now.Before(time.Unix(r.Expires, 0).Add(p.Leeway)) {
		return ReasonExpired
	}
	if r.NotBefore != 0 && now.Add(p.Leeway).Before(time.Unix(r.NotBefore, 0)) {
		return ReasonNotYetValid
	}
	if p.Issuer != "" && r.Issuer != p.Issuer {
		return ReasonWrongIssuer
	}
	if p.Audience != "" && !contains(r.Audience, p.Audience) {
		return ReasonWrongAudience
	}
	for _, s := range p.Scopes {
		if !r.HasScope(s) {
			return ReasonInsufficientScope
		}
	}
	return ""
}

func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}
