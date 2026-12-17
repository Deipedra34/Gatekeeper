package proxy

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sync"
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

	// headers decides which forwarded headers a mirrored request gets,
	// and maxBody is the largest request body mirrored.
	headers mirror.HeaderPolicy
	maxBody int64
}

// buildMirror compiles rt's mirror section; nil when it doesn't mirror.
func (r *Router) buildMirror(gen *mirror.Generation, rt config.Route, label string) (*mirrorRoute, error) {
	if !rt.MirrorEnabled() {
		return nil, nil
	}
	cfg := *rt.Mirror
	mr := &mirrorRoute{
		state:   gen.Route(label, cfg),
		headers: mirror.NewHeaderPolicy(cfg.ExcludeHeaders, cfg.ForwardCredentials, r.apiKeyHeader),
		maxBody: cfg.MaxBodyBytes,
	}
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

// Reasons a request chosen for mirroring wasn't mirrored after all: the
// "reason" label of gatekeeper_mirror_dropped_total.
const (
	mirrorDropQueueFull    = "queue_full"
	mirrorDropBodyTooLarge = "body_too_large"
	mirrorDropAutoDisabled = "auto_disabled"
	mirrorDropCircuitOpen  = "circuit_open"
	mirrorDropShutdown     = "shutdown"
)

// mirrorCall follows one request chosen for mirroring through the
// primary path. The retry transport fills it in: the snapshot of the
// request as forwarded, and whether it really reached a backend. The
// router hands it to the route's worker pool once the primary is done.
type mirrorCall struct {
	route   *mirrorRoute
	variant string

	mu        sync.Mutex
	snapshot  *mirror.Snapshot
	skip      string
	forwarded bool
}

type mirrorCallKey struct{}

// withMirrorCall returns req carrying mc, for the retry transport.
func withMirrorCall(req *http.Request, mc *mirrorCall) *http.Request {
	return req.WithContext(context.WithValue(req.Context(), mirrorCallKey{}, mc))
}

// mirrorCallFrom returns the mirrorCall ctx carries, if any.
func mirrorCallFrom(ctx context.Context) *mirrorCall {
	mc, _ := ctx.Value(mirrorCallKey{}).(*mirrorCall)
	return mc
}

// capture snapshots req, the request exactly as the gateway forwards it,
// whose body the retry transport has already buffered into body. Only
// the first call counts: retries forward the same request.
func (mc *mirrorCall) capture(req *http.Request, body []byte) {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	if mc.snapshot != nil || mc.skip != "" {
		return
	}
	if !mirror.BodyFits(req.ContentLength, body, mc.route.maxBody) {
		mc.skip = mirrorDropBodyTooLarge
		return
	}
	mc.snapshot = mirror.NewSnapshot(req, body, mc.route.headers)
}

// markForwarded records that an attempt really went to a primary
// backend: a request failed fast by an open circuit or no healthy
// backend, or answered by an injected fault in place of the backend, is
// never mirrored.
func (mc *mirrorCall) markForwarded() {
	mc.mu.Lock()
	mc.forwarded = true
	mc.mu.Unlock()
}
