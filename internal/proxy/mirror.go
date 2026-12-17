package proxy

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"time"

	"gatekeeper/internal/circuitbreaker"
	"gatekeeper/internal/config"
	"gatekeeper/internal/lb"
	"gatekeeper/internal/mirror"
)

// mirrorIdleConnTimeout closes a shadow backend's idle connections
// sooner than Go's default, since a reload replaces its transport.
const mirrorIdleConnTimeout = 30 * time.Second

// WithMirrorHub keeps the router's mirroring state — worker pools,
// shadow circuit breakers, auto_disable guards, recent mismatches — in
// hub instead of a private one. The gateway passes one long-lived hub to
// every router it builds, so a reload neither drops in-flight mirrored
// requests nor resets that state, and shutdown reaches them all.
func WithMirrorHub(hub *mirror.Hub) Option {
	return func(r *Router) { r.mirrors = hub }
}

// mirrorRoute is a route's compiled mirror section. A route without one
// has a nil *mirrorRoute and never looks further.
type mirrorRoute struct {
	state *mirror.RouteState

	// shadows spreads mirrored requests over the shadow backends. Its
	// backends belong to the mirror alone: they're in no backend set, so
	// they get no health checks, report nothing to the route's passive
	// health checks or /metrics backend series, and share no circuit
	// breaker with the route's own backends.
	shadows *lb.Pool

	// transports are the shadow backends' HTTP transports, so the router
	// can close their idle connections when it's closed.
	transports []*http.Transport
}

// buildMirror compiles rt's mirror section; nil when it doesn't mirror.
func (r *Router) buildMirror(gen *mirror.Generation, rt config.Route, label string) (*mirrorRoute, error) {
	if !rt.MirrorEnabled() {
		return nil, nil
	}
	cfg := *rt.Mirror
	mr := &mirrorRoute{state: gen.Route(label, cfg)}
	var backends []*lb.Backend
	for _, bc := range cfg.EffectiveBackends() {
		target, err := url.Parse(bc.Target)
		if err != nil {
			return nil, fmt.Errorf("proxy: route %s: mirror: invalid target %q: %w", label, bc.Target, err)
		}
		tlsCfg, err := newBackendTLSConfig(label, bc.Target, *bc.BackendTLS)
		if err != nil {
			return nil, err
		}
		transport := newBackendTransport(tlsCfg)
		transport.IdleConnTimeout = mirrorIdleConnTimeout
		transport.MaxIdleConnsPerHost = cfg.MaxConcurrent
		mr.transports = append(mr.transports, transport)
		backends = append(backends, lb.NewBackend(label, target, lb.Settings{
			Weight: bc.Weight, Transport: transport, TLSConfig: tlsCfg,
			Breaker: mirrorBreaker(mr.state, cfg.CircuitBreaker, lb.Label(target)),
		}))
	}
	mr.shadows = lb.NewPool(lb.PoolConfig{
		Route:    label,
		Strategy: cfg.EffectiveLBStrategy(),
	}, backends, nil, log.Default())
	return mr, nil
}

// mirrorBreaker returns the circuit breaker of one shadow backend, or nil
// when the mirror's circuit_breaker is off. It's the shadow backend's
// own: it reports to no metric the route's breakers report to, and only
// mirrored requests feed it. While it's open, the shadow backend gets no
// mirrored requests; after open_duration it gets a trial one. It's kept
// across reloads that leave its target and settings unchanged.
func mirrorBreaker(state *mirror.RouteState, cb config.RouteCircuitBreaker, target string) *circuitbreaker.CircuitBreaker {
	if !cb.IsEnabled() || cb.FailureThreshold <= 0 {
		return nil
	}
	cfg := circuitbreaker.Config{
		FailureThreshold:    cb.FailureThreshold,
		OpenDuration:        cb.OpenDuration.Duration,
		HalfOpenMaxRequests: max(cb.HalfOpenMaxRequests, 1),
		SuccessesToClose:    max(cb.HalfOpenSuccessesToClose, 1),
		FailuresToReopen:    max(cb.HalfOpenFailuresToReopen, 1),
	}
	return state.Breaker(target, fmt.Sprintf("%+v", cfg), func() *circuitbreaker.CircuitBreaker {
		return circuitbreaker.New(cfg, nil, "")
	})
}

// closeIdle closes the shadow backends' idle connections.
func (mr *mirrorRoute) closeIdle() {
	for _, t := range mr.transports {
		t.CloseIdleConnections()
	}
}
