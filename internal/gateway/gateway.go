// Package gateway assembles Gatekeeper's request-handling pipeline —
// routes, rate-limit rules, client tiers, algorithm selection, auth and
// CORS settings — from a config.Config, and lets that pipeline be rebuilt
// and swapped atomically at runtime. A SIGHUP-triggered config reload
// therefore takes effect without dropping in-flight requests or
// restarting the process.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"gatekeeper/internal/accesscontrol"
	"gatekeeper/internal/cache"
	"gatekeeper/internal/config"
	"gatekeeper/internal/discovery"
	"gatekeeper/internal/fault"
	"gatekeeper/internal/introspection"
	"gatekeeper/internal/lb"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/middleware"
	"gatekeeper/internal/mirror"
	"gatekeeper/internal/proxy"
	"gatekeeper/internal/quota"
	"gatekeeper/internal/ratelimiter"
	"gatekeeper/internal/ratelimiter/store"
	"gatekeeper/internal/split"
	"gatekeeper/internal/tracing"
	"gatekeeper/internal/validation"
	"gatekeeper/internal/websocket"
)

// Gateway is an http.Handler whose behaviour is derived from a
// config.Config that can be reloaded at runtime. The live pipeline is
// held in an atomic pointer: ServeHTTP reads it without locking, and
// Reload swaps in a freshly built one with a single store, so every
// request runs entirely on the old config or entirely on the new one —
// never a mix of the two.
type Gateway struct {
	store   store.Store
	cache   *cache.Cache
	metrics *metrics.Metrics
	logger  *log.Logger

	// wsHub tracks proxied WebSocket connections. Like the store, it
	// outlives every reload: a connection opened under one config keeps
	// counting toward its route's limits after the next, and Shutdown
	// reaches it either way.
	wsHub *websocket.Hub

	// backends tracks every load-balanced backend for /metrics; like
	// wsHub it outlives reloads. router is the live router, kept so the
	// next reload can share unchanged backends with it and drain the
	// removed ones.
	backends *lb.Registry
	router   atomic.Pointer[proxy.Router]

	// splits holds the live traffic splits. Like backends it outlives
	// reloads, so weights an operator set, a rollout's progress, and
	// rollbacks survive a reload that leaves a route's split alone.
	splits *split.Registry

	// grpcHub tracks gRPC calls in flight. Like wsHub it outlives
	// reloads, so concurrency limits span them.
	grpcHub *proxy.GRPCHub

	// mirrors holds the mirroring routes' worker pools and the mirror
	// state worth keeping across reloads: shadow circuit breakers,
	// auto_disable guards, recent mismatches. Like wsHub it outlives every
	// reload, so a reload never drops a mirrored request in flight, and
	// shutdown drains them all.
	mirrors *mirror.Hub

	// discovery runs the service discovery groups routes take backends
	// from. It outlives reloads: a reload that leaves a group's settings
	// alone keeps its watcher and instances, and only the groups that
	// changed are recreated.
	discovery *discovery.Manager

	// faults holds the fault injection rules. It outlives reloads, so a
	// rule's max_duration counts from when it came into force, not from
	// the last reload, and rules added through the admin API survive one.
	faults *fault.Registry

	configPath string

	reloadMu sync.Mutex // serialises Reload against itself
	pipeline atomic.Pointer[http.Handler]
	current  atomic.Pointer[config.Config]
	limiters atomic.Pointer[map[string]ratelimiter.Limiter]
	loadedAt atomic.Pointer[time.Time] // when current was loaded

	// access is the current config's compiled access control; nil when
	// none is configured.
	access atomic.Pointer[accesscontrol.Controller]
	// accessLog rate limits access control log lines. It outlives
	// reloads, so a reload mid-flood doesn't reset the limit.
	accessLog *accesscontrol.LogThrottle
	// authLog rate limits the log lines of refused introspected tokens,
	// and outlives reloads too.
	authLog *accesscontrol.LogThrottle

	// validationLog does the same for the log lines of requests that
	// fail OpenAPI validation, and validationStats keeps each route's
	// validation counts across reloads.
	validationLog   *accesscontrol.LogThrottle
	validationStats *validation.StatsRegistry

	// introspector validates opaque tokens for introspection routes; nil
	// without an endpoint configured. It's kept across reloads that leave
	// its settings alone.
	introspector atomic.Pointer[introspector]
	// introspectionStats are the introspector's counts, kept across
	// reloads that replace it.
	introspectionStats *introspection.Stats

	// tracer is the tracing pipeline the current request pipeline uses.
	// It's rebuilt on Reload only when the tracing section changed.
	tracer      atomic.Pointer[tracing.Provider]
	tracingOpts []tracing.Option

	retiringMu sync.Mutex
	retiring   map[*tracing.Provider]*time.Timer

	// quota is the live quota engine; nil with quotas off. quotaLog rate
	// limits its log lines and outlives reloads.
	quota    atomic.Pointer[quota.Engine]
	quotaLog *accesscontrol.LogThrottle

	// keys is managed API keys; nil with them off. It's kept across
	// reloads that leave their settings alone.
	keys atomic.Pointer[keyService]
}

// Option customises a Gateway.
type Option func(*Gateway)

// WithTracingOptions passes options to every tracing provider the
// gateway builds — used by tests to attach an in-memory span recorder.
func WithTracingOptions(opts ...tracing.Option) Option {
	return func(g *Gateway) { g.tracingOpts = append(g.tracingOpts, opts...) }
}

// retireDelay is how long a tracing provider replaced by a reload keeps
// running, so requests already in flight on the old pipeline can still
// finish and export their spans.
const retireDelay = 15 * time.Second

// New builds a Gateway serving cfg, which must already have been loaded
// (and validated) from configPath. The store and metrics collectors are
// created once by the caller and reused across every reload — only the
// config-derived pieces (router, limiters, middleware chain) are rebuilt
// when Reload runs.
func New(cfg *config.Config, configPath string, st store.Store, m *metrics.Metrics, logger *log.Logger, opts ...Option) (*Gateway, error) {
	if logger == nil {
		logger = log.Default()
	}
	g := &Gateway{
		store:      st,
		cache:      cache.New(st),
		metrics:    m,
		logger:     logger,
		configPath: configPath,
		wsHub:      websocket.NewHub(m),
		grpcHub:    proxy.NewGRPCHub(),
		backends:   lb.NewRegistry(),
		retiring:   map[*tracing.Provider]*time.Timer{},
		accessLog:  accesscontrol.NewLogThrottle(logger, accessLogInterval, accessLogBurst),

		validationLog:   accesscontrol.NewLogThrottle(logger, accessLogInterval, accessLogBurst),
		validationStats: validation.NewStatsRegistry(),
		authLog:         accesscontrol.NewLogThrottle(logger, accessLogInterval, accessLogBurst),
		quotaLog:        accesscontrol.NewLogThrottle(logger, accessLogInterval, accessLogBurst),

		introspectionStats: introspection.NewStats(),
		mirrors:            mirror.NewHub(logger),
	}
	var obs discovery.Observer
	if m != nil {
		obs = discoveryMetrics{m}
	}
	g.discovery = discovery.NewManager(logger, discovery.WithObserver(obs))
	g.splits = split.NewRegistry(split.WithEvents(g.onSplitEvent))
	g.faults = fault.NewRegistry(fault.WithEvents(g.onFaultEvent))
	if m != nil {
		m.SetBackendSource(g.backends.Snapshot)
		m.SetActiveBansSource(g.activeBans)
		m.SetVariantWeightSource(g.variantWeights)
		m.SetFaultSource(g.faultRoutes)
		m.SetIntrospectionBreakerSource(g.introspectionBreakerState)
		m.SetMirrorSource(g.mirrors.States)
		m.SetQuotaHotSource(g.quotaHot)
		m.SetManagedKeysSource(g.managedKeyStats)
	}
	for _, opt := range opts {
		opt(g)
	}
	tp, err := g.newTracer(cfg)
	if err != nil {
		return nil, err
	}
	b, err := g.build(cfg, tp, nil)
	if err != nil {
		_ = tp.Shutdown(context.Background())
		g.discovery.Close()
		return nil, err
	}
	g.install(cfg, b, tp)
	return g, nil
}

// install makes b, built from cfg, the live pipeline.
func (g *Gateway) install(cfg *config.Config, b *built, tp *tracing.Provider) {
	g.pipeline.Store(&b.handler)
	g.router.Store(b.router)
	g.current.Store(cfg)
	g.limiters.Store(&b.limiters)
	g.access.Store(b.access)
	g.installIntrospector(b.introspector)
	g.splits.Commit(b.router.SplitRoutes())
	g.configureFaults(cfg)
	g.tracer.Store(tp)
	g.quota.Store(b.quota)
	g.installKeys(cfg, b.keys)
	now := time.Now()
	g.loadedAt.Store(&now)
}

// Close stops background work tied to the current config — active
// health checks on backends, fault rules' expiry timer, and any mirrored
// request ShutdownMirrors left running. Call it on shutdown.
func (g *Gateway) Close() {
	if r := g.router.Load(); r != nil {
		r.Close()
	}
	g.mirrors.Close()
	g.discovery.Close()
	g.faults.Close()
	if in := g.introspector.Load(); in != nil {
		in.in.Close()
	}
	if s := g.Keys(); s != nil {
		s.Close() // writes the last last_used_at batch
	}
}

// ServeHTTP dispatches the request to the currently active pipeline.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	(*g.pipeline.Load()).ServeHTTP(w, r)
}

// Config returns the config the gateway is currently serving. The
// returned value must not be mutated.
func (g *Gateway) Config() *config.Config {
	return g.current.Load()
}

// ConfigPath returns the path of the config file Reload reads.
func (g *Gateway) ConfigPath() string { return g.configPath }

// ConfigLoadedAt returns when the config currently served was loaded:
// startup, or the last successful Reload.
func (g *Gateway) ConfigLoadedAt() time.Time { return *g.loadedAt.Load() }

// ValidateConfigFile loads and validates the config file Reload would
// read, and the OpenAPI specs its routes validate against, without
// applying any of it.
func (g *Gateway) ValidateConfigFile() error {
	cfg, err := config.Load(g.configPath)
	if err != nil {
		return err
	}
	return checkSpecs(cfg)
}

// Limiter returns the live rate limiter for tier.
func (g *Gateway) Limiter(tier string) (ratelimiter.Limiter, bool) {
	l, ok := (*g.limiters.Load())[tier]
	return l, ok
}

// AccessControl returns the current config's compiled access control,
// or nil when none is configured.
func (g *Gateway) AccessControl() *accesscontrol.Controller { return g.access.Load() }

// Cache returns the response cache, shared by every config.
func (g *Gateway) Cache() *cache.Cache { return g.cache }

// Backends returns every load-balanced backend, including any still
// draining after a reload removed them.
func (g *Gateway) Backends() []*lb.Backend { return g.backends.Backends() }

// Tracer returns the tracing provider the current pipeline uses (a
// disabled one when tracing is off).
func (g *Gateway) Tracer() *tracing.Provider { return g.tracer.Load() }

// ShutdownWebSockets closes every proxied WebSocket connection
// gracefully — a Close frame to both sides, then up to ctx's deadline for
// the closing handshake — and refuses new ones from then on.
// http.Server.Shutdown doesn't cover these: once upgraded, a connection
// is hijacked and no longer tracked by the server. Connections still open
// when ctx is done are dropped, and ctx's error is returned.
func (g *Gateway) ShutdownWebSockets(ctx context.Context) error {
	return g.wsHub.Shutdown(ctx)
}

// ShutdownGRPC drains proxied gRPC calls: those still open drain_timeout
// (server.http2.drain_timeout) after it starts are ended with
// UNAVAILABLE, as trailers, and new ones are refused. Run it alongside
// the HTTP server's Shutdown, which sends every HTTP/2 connection a
// GOAWAY first and then waits for these calls to finish. Calls still
// open when ctx is done are left to the server, and ctx's error is
// returned.
func (g *Gateway) ShutdownGRPC(ctx context.Context) error {
	drain := g.Config().Server.HTTP2.WithDefaults(g.Config().Server).DrainTimeout.Duration
	return g.grpcHub.Shutdown(ctx, drain)
}

// Discovery returns the service discovery groups' manager.
func (g *Gateway) Discovery() *discovery.Manager { return g.discovery }

// ShutdownMirrors stops the mirroring routes taking new mirrored
// requests, and lets those queued and in flight finish until ctx is
// done; then the rest are cancelled. It returns once none is running:
// nil if they all finished in time, ctx's error otherwise. Call it once
// the HTTP server has drained, so the last requests' copies are queued
// before it starts.
func (g *Gateway) ShutdownMirrors(ctx context.Context) error {
	return g.mirrors.Shutdown(ctx)
}

// Reload re-reads and validates the config file the gateway was started
// with, then atomically swaps the resulting pipeline into place. If the
// file is missing, malformed, or fails validation, the active pipeline is
// left untouched and the error is returned; callers should log it and
// keep serving with the existing config. The OpenAPI specs routes
// validate against are re-read too, and a missing or invalid one fails
// the reload the same way, keeping the specs already in force.
func (g *Gateway) Reload() error {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	cfg, err := config.Load(g.configPath)
	if err != nil {
		return err
	}

	old := g.tracer.Load()
	tp := old
	if !reflect.DeepEqual(cfg.Tracing, old.Config()) {
		if tp, err = g.newTracer(cfg); err != nil {
			return err
		}
	}
	oldRouter := g.router.Load()
	b, err := g.build(cfg, tp, oldRouter)
	if err != nil {
		if tp != old {
			_ = tp.Shutdown(context.Background())
		}
		return err
	}
	// Backends shared with the old router pick up their new settings now,
	// right before the swap; backends the new config dropped drain behind
	// it — in-flight requests finish, new ones go elsewhere.
	b.router.Activate()
	g.install(cfg, b, tp)
	oldRouter.Retire(b.router)
	if tp != old {
		g.retire(old)
	}
	return nil
}

// ShutdownTracing flushes buffered spans and stops every tracing
// provider (including any a reload replaced and is about to retire),
// waiting at most until ctx is done. Call it after the HTTP server has
// drained, so the last requests' spans are exported too.
func (g *Gateway) ShutdownTracing(ctx context.Context) error {
	g.retiringMu.Lock()
	providers := []*tracing.Provider{g.tracer.Load()}
	for p, timer := range g.retiring {
		timer.Stop()
		providers = append(providers, p)
	}
	g.retiring = map[*tracing.Provider]*time.Timer{}
	g.retiringMu.Unlock()

	var errs []error
	for _, p := range providers {
		errs = append(errs, p.Shutdown(ctx))
	}
	return errors.Join(errs...)
}

func (g *Gateway) newTracer(cfg *config.Config) (*tracing.Provider, error) {
	tp, err := tracing.New(context.Background(), cfg.Tracing, g.logger, g.tracingOpts...)
	if err != nil {
		return nil, err
	}
	if tp.Enabled() {
		g.logger.Printf("tracing: enabled (%s)", tp.Description())
	}
	return tp, nil
}

// retire shuts p down after retireDelay.
func (g *Gateway) retire(p *tracing.Provider) {
	if !p.Enabled() {
		return
	}
	g.retiringMu.Lock()
	defer g.retiringMu.Unlock()
	g.retiring[p] = time.AfterFunc(retireDelay, func() {
		g.retiringMu.Lock()
		delete(g.retiring, p)
		g.retiringMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = p.Shutdown(ctx)
	})
}

// build assembles the reverse proxy and middleware chain for cfg. It
// touches nothing on g, so a failure part-way through leaves the active
// pipeline untouched.
// prev, if non-nil, is the live router being replaced; the new router is
// then built to share its unchanged backends and isn't live until
// Activate. On error, nothing live has been touched.
func (g *Gateway) build(cfg *config.Config, tp *tracing.Provider, prev *proxy.Router) (*built, error) {
	quotas, err := g.buildQuota(cfg)
	if err != nil {
		return nil, err
	}
	opts := []proxy.Option{
		proxy.WithQuota(quotas),
		proxy.WithWebSocketHub(g.wsHub), proxy.WithGRPCHub(g.grpcHub), proxy.WithBackendRegistry(g.backends), proxy.WithTransformConfig(cfg.Transform),
		proxy.WithSplitRegistry(g.splits), proxy.WithAPIKeyHeader(cfg.Auth.Header),
		proxy.WithFaultRegistry(g.faults), proxy.WithMetricsPath(cfg.Metrics.Path),
		proxy.WithValidationLog(g.validationLog), proxy.WithValidationStats(g.validationStats),
		proxy.WithMirrorHub(g.mirrors), proxy.WithDiscovery(g.discovery),
	}
	if prev != nil {
		opts = append(opts, proxy.WithPrevious(prev))
	}
	router, err := proxy.NewRouter(cfg.Routes, cfg.Proxy, g.metrics, g.cache, opts...)
	if err != nil {
		return nil, err
	}

	limiters, err := buildLimiters(cfg, g.store)
	if err != nil {
		router.Discard()
		return nil, err
	}
	methodLimiters, err := buildGRPCMethodLimiters(cfg, g.store)
	if err != nil {
		router.Discard()
		return nil, err
	}

	intro, freshIntro, err := g.buildIntrospector(cfg)
	if err != nil {
		router.Discard()
		return nil, err
	}
	keys, freshKeys, err := g.buildKeys(cfg)
	if err != nil {
		router.Discard()
		if freshIntro {
			intro.in.Close()
		}
		return nil, err
	}
	discard := func() {
		router.Discard()
		if freshKeys {
			keys.svc.Close()
		}
		if freshIntro {
			intro.in.Close()
		}
	}
	authOpts := []middleware.AuthOption{middleware.WithAuthLog(g.authLog)}
	if intro != nil {
		authOpts = append(authOpts, middleware.WithIntrospector(intro.in))
	}
	if keys != nil {
		authOpts = append(authOpts, middleware.WithManagedKeys(keys.svc, router.RouteLabelFor),
			middleware.WithKeyExpiryWarning(cfg.APIKeys.Managed.ExpiryWarning.Duration))
	}
	auth, err := middleware.Auth(cfg.Auth, router.AuthModeFor, g.metrics, authOpts...)
	if err != nil {
		discard()
		return nil, err
	}
	g.logIntrospection(cfg)
	if !cfg.Auth.Enabled && routesAcceptJWT(cfg.Routes) {
		g.logger.Printf("auth: auth.enabled is false, so routes with auth_mode jwt or either are NOT protected")
	}
	if !cfg.Auth.Enabled && routesUse(cfg.Routes, config.AuthModeIntrospection) {
		g.logger.Printf("auth: auth.enabled is false, so routes with auth_mode introspection are NOT protected: no token is checked")
	}

	access, err := buildAccessControl(cfg, g.store)
	if err != nil {
		discard()
		return nil, err
	}
	g.logAccessControl(cfg)
	g.logTrafficSplits(router.SplitRoutes())
	g.logValidation(router.Validators())
	g.logMirrors(cfg)
	g.logDiscovery(cfg)
	g.logQuotas(cfg)
	g.logKeys(cfg, keys)

	mws := []middleware.Middleware{
		// Outermost but for tracing, so every refusal of a gRPC call —
		// access control's included — reaches the client as a gRPC status.
		middleware.GRPCErrors(router.GRPCCallFor,
			middleware.WithGRPCRefusalMetrics(g.metrics, router.GRPCMetricLabels)),
		middleware.RequestMetrics(g.metrics, router.RouteLabelFor),
	}
	if access != nil {
		// As early as possible, so a blocked address costs one list
		// lookup: no request ID, no per-request log line, and nothing
		// from auth, the rate limiter (no tokens), the cache, the circuit
		// breaker, or a backend.
		mws = append(mws, middleware.AccessControl(access, router.RouteLabelFor,
			middleware.WithAccessMetrics(g.metrics), middleware.WithAccessLog(g.accessLog)))
	}
	h := middleware.Chain(router, append(mws,
		// Early, so every response — 401s and 429s included — carries it.
		middleware.RequestID(cfg.Transform.RequestID),
		middleware.RequestLogger(g.logger),
		middleware.WebSocketHandshake(router.RouteLabelFor),
		middleware.CORS(cfg.CORS),
		auth,
		middleware.RateLimit(cfg.RateLimit, limiters, g.metrics, middleware.WithStoreType(cfg.Storage.Backend),
			middleware.WithLimitOverride(grpcLimitOverride(router, methodLimiters))),
	)...)
	// Outermost, so the server span covers the whole request and every
	// stage below can start its span from it. A no-op when disabled.
	h = tp.Handler(h, router.RouteLabelFor)
	return &built{handler: h, router: router, limiters: limiters, access: access, introspector: intro, quota: quotas, keys: keys}, nil
}

// built is everything build derives from one config.
type built struct {
	handler      http.Handler
	router       *proxy.Router
	limiters     map[string]ratelimiter.Limiter
	access       *accesscontrol.Controller
	introspector *introspector
	quota        *quota.Engine
	keys         *keyService
}

func routesAcceptJWT(routes []config.Route) bool {
	for _, rt := range routes {
		if mode := rt.EffectiveAuthMode(); mode == config.AuthModeJWT || mode == config.AuthModeEither {
			return true
		}
	}
	return false
}

// buildLimiters creates one Limiter per configured tier, all sharing st
// so client counter state survives a reload instead of resetting.
func buildLimiters(cfg *config.Config, st store.Store) (map[string]ratelimiter.Limiter, error) {
	limiters := make(map[string]ratelimiter.Limiter, len(cfg.RateLimit.Tiers))
	for name, tier := range cfg.RateLimit.Tiers {
		rule := ratelimiter.Rule{Rate: tier.RequestsPerSecond, Burst: tier.Burst}
		limiter, err := ratelimiter.New(cfg.RateLimit.Algorithm, st, rule)
		if err != nil {
			return nil, fmt.Errorf("gateway: tier %q: %w", name, err)
		}
		limiters[name] = limiter
	}
	return limiters, nil
}

// buildGRPCMethodLimiters creates a limiter for every grpc.methods entry
// that sets a rate_limit, keyed as proxy.GRPCRateLimitKey names it. They
// share st, like the tier limiters, so their buckets survive a reload.
func buildGRPCMethodLimiters(cfg *config.Config, st store.Store) (map[string]ratelimiter.Limiter, error) {
	out := map[string]ratelimiter.Limiter{}
	for _, rt := range cfg.Routes {
		if !rt.GRPCEnabled() {
			continue
		}
		for _, m := range rt.GRPC.Methods {
			if m.RateLimit == nil {
				continue
			}
			rule := ratelimiter.Rule{Rate: m.RateLimit.RequestsPerSecond, Burst: m.RateLimit.Burst}
			l, err := ratelimiter.New(cfg.RateLimit.Algorithm, st, rule)
			if err != nil {
				return nil, fmt.Errorf("gateway: route %s: grpc.methods %s: %w", rt.Label(), m.Selector(), err)
			}
			out[proxy.GRPCRateLimitKey(rt.Label(), m.Selector())] = l
		}
	}
	return out, nil
}

// grpcLimitOverride resolves a gRPC call's per-method rate limit, if its
// grpc.methods entry sets one.
func grpcLimitOverride(router *proxy.Router, limiters map[string]ratelimiter.Limiter) func(*http.Request) (ratelimiter.Limiter, string, bool) {
	return func(r *http.Request) (ratelimiter.Limiter, string, bool) {
		if len(limiters) == 0 {
			return nil, "", false
		}
		key, _, ok := router.GRPCRateLimitFor(r)
		if !ok {
			return nil, "", false
		}
		l, ok := limiters[key]
		return l, key, ok
	}
}

// routesUse reports whether any route has auth_mode mode.
func routesUse(routes []config.Route, mode string) bool {
	for _, rt := range routes {
		if rt.EffectiveAuthMode() == mode {
			return true
		}
	}
	return false
}
