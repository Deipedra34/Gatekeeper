package admin

import (
	"net/http"

	"gatekeeper/internal/introspection"
)

// introspection serves GET /admin/v1/introspection: whether token
// introspection is configured, the endpoint and its health (circuit
// breaker state, last success and error), the settings in force, and
// cache and call counts since the gateway started. No token, token hash,
// or client secret ever appears.
func (s *Server) introspection(w http.ResponseWriter, _ *http.Request) {
	in := s.gw.Introspector()
	if in == nil {
		writeJSON(w, http.StatusOK, map[string]any{"configured": false})
		return
	}
	cfg := in.Config()
	breaker := in.BreakerState()
	writeJSON(w, http.StatusOK, map[string]any{
		"configured": true,
		"endpoint": map[string]any{
			"url":                   in.Client().Endpoint(),
			"host":                  in.Client().Host(),
			"insecure_http":         cfg.Insecure(),
			"client_id":             cfg.ClientID,
			"circuit_breaker_state": breaker.String(),
			"healthy":               breaker.String() == "closed",
		},
		"settings": map[string]any{
			"timeout":            cfg.Timeout.String(),
			"required_scopes":    nonNil(cfg.RequiredScopes),
			"required_audience":  cfg.RequiredAudience,
			"issuer":             cfg.Issuer,
			"identity_field":     cfg.IdentityField,
			"cache_ttl":          cfg.CacheTTL.String(),
			"negative_cache_ttl": cfg.NegativeCacheTTL.String(),
			"on_error":           cfg.OnError,
			"max_stale":          cfg.MaxStale.String(),
			"use_in_either":      cfg.UseInEither,
			"forwarded_headers":  nonNil(in.ForwardHeaders()),
			"per_ip_rate_limit": map[string]any{
				"requests_per_second": cfg.PerIPRateLimit.RequestsPerSecond,
				"burst":               cfg.PerIPRateLimit.Burst,
			},
		},
		"stats": statsOf(in),
	})
}

func statsOf(in *introspection.Introspector) introspection.StatsSnapshot {
	return in.Stats().Snapshot()
}
