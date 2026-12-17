package gateway

import (
	"net/url"
	"strings"

	"gatekeeper/internal/config"
	"gatekeeper/internal/lb"
	"gatekeeper/internal/mirror"
)

// logMirrors describes each mirroring route at startup and on every
// reload, with a loud warning for a route that mirrors methods that can
// change state, or forwards credentials to its shadow backends.
func (g *Gateway) logMirrors(cfg *config.Config) {
	for _, rt := range cfg.Routes {
		if !rt.MirrorEnabled() {
			continue
		}
		m := rt.Mirror
		shadows := make([]string, 0, len(m.Backends))
		for _, b := range m.Backends {
			shadows = append(shadows, redactedTarget(b.Target))
		}
		g.logger.Printf("mirror: route %s mirrors %g%% of %s requests to %s (max_concurrent=%d queue_size=%d timeout=%s)",
			rt.Label(), m.EffectiveSamplePercent(), strings.Join(m.EffectiveMethods(), ", "), strings.Join(shadows, ", "),
			m.MaxConcurrent, m.QueueSize, m.Timeout.Duration)
		if unsafe := m.UnsafeMethods(); len(unsafe) > 0 {
			g.logger.Printf("mirror: WARNING: route %s mirrors %s requests (allow_unsafe_methods: true). Every one of them is REPLAYED on %s: "+
				"orders, payments, emails, webhooks, and deletes happen twice unless the shadow backends write to an isolated store "+
				"and skip side effects for requests carrying %s: true.",
				rt.Label(), strings.Join(unsafe, ", "), strings.Join(shadows, ", "), mirror.HeaderMirror)
		}
		if m.ForwardCredentials {
			g.logger.Printf("mirror: WARNING: route %s forwards clients' credentials (Authorization, cookies, API keys) to its shadow backends (forward_credentials: true)", rt.Label())
		}
	}
}

// redactedTarget renders a shadow backend's URL for the log, without any
// credentials embedded in it.
func redactedTarget(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return "(invalid URL)"
	}
	return lb.Label(u)
}

// MirrorRoute returns the live mirroring state of the route labelled
// label; false when it doesn't mirror requests.
func (g *Gateway) MirrorRoute(label string) (*mirror.RouteState, bool) {
	return g.mirrors.Route(label)
}
