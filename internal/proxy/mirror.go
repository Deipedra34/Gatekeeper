package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"gatekeeper/internal/circuitbreaker"
	"gatekeeper/internal/config"
	"gatekeeper/internal/fault"
	"gatekeeper/internal/grpcwire"
	"gatekeeper/internal/lb"
	"gatekeeper/internal/middleware"
	"gatekeeper/internal/mirror"
	"gatekeeper/internal/tracing"
	"gatekeeper/internal/websocket"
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
	// can close their idle connections when it's closed. Discovered
	// shadow backends add theirs as they appear, under mu.
	mu         sync.Mutex
	transports []*http.Transport

	// set and dynamic, on a mirror whose shadow backends come from
	// service discovery, hold those backends — in a set of the mirror's
	// own, apart from the route's — and keep shadows in step with the
	// discovery group.
	set     *lb.Set
	dynamic *dynamicPool

	// headers decides which forwarded headers a mirrored request gets,
	// and maxBody is the largest request body mirrored.
	headers mirror.HeaderPolicy
	// apiKeyHeader is the gateway's API key header.
	apiKeyHeader string
	maxBody      int64

	// methods are the methods mirrored, sampler picks the share of their
	// requests that are, and hostOverride is the mirrored requests' Host
	// header, when set.
	methods      map[string]bool
	sampler      mirror.Sampler
	hostOverride string

	// timeout bounds each mirrored request, response body included.
	timeout time.Duration

	// variants, on a split route, are the variants whose requests are
	// mirrored; nil mirrors them whichever variant served them.
	variants map[string]bool

	// comparer compares mirrored responses with the primary's; nil when
	// the route doesn't compare them. logMismatches logs each mismatch's
	// redacted summary, rate limited.
	comparer      *mirror.Comparer
	logMismatches bool
}

// buildMirror compiles rt's mirror section; nil when it doesn't mirror.
func (r *Router) buildMirror(gen *mirror.Generation, rt config.Route, label string) (*mirrorRoute, error) {
	if !rt.MirrorEnabled() {
		return nil, nil
	}
	cfg := *rt.Mirror
	mr := &mirrorRoute{
		state:        gen.Route(label, cfg),
		apiKeyHeader: r.apiKeyHeader,
		headers:      mirror.NewHeaderPolicy(cfg.ExcludeHeaders, cfg.ForwardCredentials, r.apiKeyHeader),
		maxBody:      cfg.MaxBodyBytes,

		methods:      map[string]bool{},
		sampler:      mirror.NewSampler(cfg.EffectiveSamplePercent()),
		hostOverride: cfg.HostOverride,
		timeout:      cfg.Timeout.Duration,
		comparer:     mirror.NewComparer(cfg.Compare),
	}
	mr.logMismatches = mr.comparer != nil && cfg.Compare.ShouldLogMismatches()
	for _, m := range cfg.EffectiveMethods() {
		mr.methods[m] = true
	}
	if len(cfg.Variants) > 0 {
		mr.variants = map[string]bool{}
		for _, v := range cfg.Variants {
			mr.variants[v] = true
		}
	}
	shadowSettings := func(target *url.URL, weight int, bt config.BackendTLSConfig) func(*lb.Settings) (lb.Settings, error) {
		return func(*lb.Settings) (lb.Settings, error) {
			tlsCfg, err := newBackendTLSConfig(label, target.String(), bt)
			if err != nil {
				return lb.Settings{}, err
			}
			transport := newBackendTransport(tlsCfg)
			transport.IdleConnTimeout = mirrorIdleConnTimeout
			transport.MaxIdleConnsPerHost = cfg.MaxConcurrent
			mr.mu.Lock()
			mr.transports = append(mr.transports, transport)
			mr.mu.Unlock()
			return lb.Settings{
				Weight: weight, Transport: transport, TLSConfig: tlsCfg,
				Breaker: mirrorBreaker(mr.state, cfg.CircuitBreaker, lb.Label(target)),
			}, nil
		}
	}
	var backends []*lb.Backend
	for _, bc := range cfg.EffectiveBackends() {
		target, err := url.Parse(bc.Target)
		if err != nil {
			return nil, fmt.Errorf("proxy: route %s: mirror: invalid target %q: %w", label, bc.Target, err)
		}
		settings, err := shadowSettings(target, bc.Weight, *bc.BackendTLS)(nil)
		if err != nil {
			return nil, err
		}
		backends = append(backends, lb.NewBackend(label, target, settings))
	}
	if cfg.Discovery != nil {
		group := label + mirrorGroupSuffix
		g, ok := r.discoveryGen.Group(group)
		if !ok {
			return nil, fmt.Errorf("proxy: route %s: no discovery group %s", label, group)
		}
		scheme := cfg.Discovery.EffectiveScheme(cfg.BackendTLS.Enabled)
		mr.set = lb.NewSet(lb.NewRegistry(), nil, log.Default())
		mr.dynamic = newDynamicPool(g, mr.set, label, scheme, cfg.Discovery.SlowStart, backends,
			func(target *url.URL, weight int) func(*lb.Settings) (lb.Settings, error) {
				return shadowSettings(target, weight, cfg.BackendTLS)
			})
		backends = mr.dynamic.initial()
	}
	mr.shadows = lb.NewPool(lb.PoolConfig{
		Route:    label,
		Strategy: cfg.EffectiveLBStrategy(),
	}, backends, nil, log.Default())
	if mr.dynamic != nil {
		mr.dynamic.pool = mr.shadows
		r.dynamic = append(r.dynamic, mr.dynamic)
	}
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
	mr.mu.Lock()
	defer mr.mu.Unlock()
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

	// trace carries the request's span, and nothing else, for the mirror
	// span to start from.
	trace context.Context

	mu        sync.Mutex
	snapshot  *mirror.Snapshot
	skip      string
	forwarded bool
	// primary is the primary backend's response, kept for comparing on a
	// route that compares; nil until its body is closed, and when the
	// primary failed. faulted is set when a fault was injected into the
	// request, whose primary response then isn't the backend's to compare.
	primary *mirror.Response
	faulted bool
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
	// A managed key imported from the config doesn't look like one, but
	// auth knows it is.
	if id, ok := middleware.IdentityFrom(req.Context()); ok && id.KeyID != "" {
		mc.snapshot.Header.Del(mc.route.apiKeyHeader)
	}
}

// capturePrimary keeps what the comparison needs of resp, the primary
// backend's response, which took latency to arrive: its status and
// headers now, and a capped copy of its body as the reverse proxy streams
// it to the client. It returns the body to stream in resp.Body's place.
func (mc *mirrorCall) capturePrimary(resp *http.Response, latency time.Duration) io.ReadCloser {
	status, header := resp.StatusCode, resp.Header.Clone()
	return mirror.CaptureBody(resp.Body, mc.route.comparer.MaxBody(), func(kept []byte, size int64, truncated bool) {
		mc.mu.Lock()
		mc.primary = &mirror.Response{
			Status: status, Header: header, Body: kept, Size: size, Truncated: truncated, Latency: latency,
		}
		mc.mu.Unlock()
	})
}

// markFaulted records that a fault was injected into the request.
func (mc *mirrorCall) markFaulted() {
	mc.mu.Lock()
	mc.faulted = true
	mc.mu.Unlock()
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

// mirrorDrainLimit is how much of a mirrored response's body is read,
// when it isn't compared, before its connection is given up on: enough
// to keep small responses' connections reusable without downloading big
// ones for nothing.
const mirrorDrainLimit = 64 << 10

// startMirror decides whether req, on its way to rt's primary backend,
// is mirrored: its method must be one the route mirrors, on a split route
// the variant serving it one the mirror takes requests from, and the
// sampler must pick it. It returns the request to forward, carrying a mirrorCall
// for the retry transport to fill in, or nil when req isn't mirrored.
func (r *Router) startMirror(rt *route, req *http.Request) (*http.Request, *mirrorCall) {
	mr := rt.mirror
	if !mr.methods[req.Method] || r.neverMirrored(req) {
		return req, nil
	}
	if mr.variants != nil && !mr.variants[rt.variant] {
		return req, nil
	}
	if !mr.sampler.Sample() {
		return req, nil
	}
	if mr.state.Guard().Paused() {
		// auto_disable tripped: paused until its cooldown ends.
		r.recordMirrorDrop(rt.label, mirrorDropAutoDisabled)
		return req, nil
	}
	mc := &mirrorCall{route: mr, variant: rt.variant}
	// Only the request's span is kept, for the mirror span to start from:
	// none of the request's context outlives it.
	mc.trace = tracing.Detach(context.Background(), req.Context())
	return withMirrorCall(req, mc), mc
}

// finishMirror hands the mirrored copy of a request whose primary
// response is complete to the route's worker pool, without ever
// waiting: when the queue is full the copy is dropped. Nothing it does
// reaches the client, whose response has already been written. It
// reports whether the copy was queued.
func (r *Router) finishMirror(rt *route, mc *mirrorCall) bool {
	mc.mu.Lock()
	snap, forwarded, skip := mc.snapshot, mc.forwarded, mc.skip
	primary := mc.primary
	if mc.faulted {
		primary = nil // an injected fault's answer, not the backend's
	}
	mc.mu.Unlock()
	if !forwarded {
		return false // never reached a primary backend
	}
	if snap == nil {
		if skip != "" {
			r.recordMirrorDrop(rt.label, skip)
		}
		return false
	}
	mr := mc.route
	variant, traceCtx := mc.variant, mc.trace
	pool, guard := mr.state.Pool(), mr.state.Guard()
	queued := pool.Submit(func(ctx context.Context) {
		r.runMirror(tracing.Detach(ctx, traceCtx), rt.label, mr, snap, variant, primary)
	})
	switch {
	case queued:
		guard.RecordQueued()
		trace.SpanFromContext(traceCtx).SetAttributes(tracing.AttrMirror.Bool(true))
	case pool.Closed():
		r.recordMirrorDrop(rt.label, mirrorDropShutdown)
	default:
		guard.RecordDropped()
		r.recordMirrorDrop(rt.label, mirrorDropQueueFull)
	}
	return queued
}

// recordMirrorDrop counts a request chosen for mirroring that wasn't sent.
func (r *Router) recordMirrorDrop(label, reason string) {
	if r.metrics != nil {
		r.metrics.MirrorDropped.WithLabelValues(label, reason).Inc()
	}
}

// recordMirrorOutcome counts a mirrored request sent to backend.
func (r *Router) recordMirrorOutcome(label string, out mirrorOutcome) {
	m := r.metrics
	if m == nil {
		return
	}
	m.MirrorRequests.WithLabelValues(label, out.backend).Inc()
	switch {
	case errors.Is(out.err, errMirrorPanic):
		m.MirrorFailures.WithLabelValues(label, out.backend, "panic").Inc()
	case out.timedOut():
		m.MirrorFailures.WithLabelValues(label, out.backend, "timeout").Inc()
	case out.status == 0 && out.err != nil:
		m.MirrorFailures.WithLabelValues(label, out.backend, "error").Inc()
	}
	if out.status != 0 {
		m.MirrorResponses.WithLabelValues(label, out.backend, strconv.Itoa(out.status)).Inc()
		m.MirrorDuration.WithLabelValues(label, out.backend).Observe(out.latency.Seconds())
	}
}

// recordMirrorCompare counts a comparison's outcome.
func (r *Router) recordMirrorCompare(label string, res mirror.Result) {
	m := r.metrics
	if m == nil {
		return
	}
	switch {
	case res.Skipped():
		m.MirrorCompare.WithLabelValues(label, "skipped").Inc()
	case res.Match():
		m.MirrorCompare.WithLabelValues(label, "match").Inc()
	default:
		m.MirrorCompare.WithLabelValues(label, "mismatch").Inc()
		for _, reason := range res.Reasons {
			m.MirrorMismatches.WithLabelValues(label, reason).Inc()
		}
	}
	m.MirrorLatencyDifference.WithLabelValues(label).Observe(res.LatencyDelta.Seconds())
}

// neverMirrored reports whether req is one no route mirrors, whatever
// its settings: a WebSocket upgrade (a connection, not a request to
// replay), a gRPC call (streams can't be replayed, and gRPC routes can't
// mirror anyway), the metrics endpoint, a health check path, or a request
// that is itself a mirror, so two gateways shadowing each other can't
// loop. The admin API is on a listener of its own and never reaches the
// router at all.
func (r *Router) neverMirrored(req *http.Request) bool {
	if websocket.IsUpgrade(req) || grpcwire.IsGRPC(req) || mirror.IsMirrored(req) {
		return true
	}
	path := req.URL.Path
	if r.metricsPath != "" && path == r.metricsPath {
		return true
	}
	return slices.ContainsFunc(fault.BuiltinExemptPaths, func(p string) bool {
		return path == p || strings.HasPrefix(path, p+"/")
	})
}

// errMirrorPanic is the outcome of a mirrored request that panicked.
var errMirrorPanic = errors.New("proxy: mirrored request panicked")

// mirrorOutcome is what became of one mirrored request.
type mirrorOutcome struct {
	backend string
	status  int
	err     error
	latency time.Duration
}

// failed reports whether the outcome counts against the shadow backend:
// an error, a timeout, or a 5xx.
func (o mirrorOutcome) failed() bool { return o.err != nil || o.status >= 500 }

// timedOut reports whether the mirrored request ran out of its timeout.
func (o mirrorOutcome) timedOut() bool { return errors.Is(o.err, context.DeadlineExceeded) }

// runMirror sends one mirrored request to a shadow backend, on a worker
// of the route's pool. ctx is the pool's, cancelled only when the
// gateway shuts down: the client's request context — which ends when the
// client's response is done, or the client goes away — never cancels a
// mirrored request. The mirror's own timeout bounds it instead, from
// sending it to the end of its response body.
//
// primary is the primary backend's response, on a route that compares;
// nil when there's nothing to compare with.
func (r *Router) runMirror(ctx context.Context, label string, mr *mirrorRoute, snap *mirror.Snapshot, variant string, primary *mirror.Response) {
	if ctx.Err() != nil {
		r.recordMirrorDrop(label, mirrorDropShutdown)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, mr.timeout)
	defer cancel()
	id := mirror.NewID()

	// A span of its own, a child of the request's server span and linked
	// to it, so the mirrored request shows up in the request's trace
	// without ever being part of its latency. Exporting it is
	// asynchronous, like every span's: nothing here waits on the
	// collector.
	parent := trace.SpanContextFromContext(ctx)
	ctx, span := tracing.Start(ctx, tracing.SpanMirror,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithLinks(trace.Link{SpanContext: parent, Attributes: []attribute.KeyValue{tracing.AttrMirror.Bool(true)}}),
		trace.WithAttributes(
			tracing.AttrMirror.Bool(true),
			tracing.AttrMirrorID.String(id),
			tracing.AttrHTTPRoute.String(label),
			tracing.AttrHTTPMethod.String(tracing.Method(snap.Method)),
		))
	defer span.End()

	req := snap.Request(ctx, id, mr.hostOverride)
	b, err := mr.shadows.Pick(req, nil, nil)
	if err != nil {
		// Every shadow backend's circuit is open.
		span.SetAttributes(tracing.AttrErrorType.String(mirrorDropCircuitOpen))
		r.recordMirrorDrop(label, mirrorDropCircuitOpen)
		return
	}
	cb := b.Breaker()
	if cb != nil && !cb.Allow() {
		span.SetAttributes(tracing.AttrErrorType.String(mirrorDropCircuitOpen))
		r.recordMirrorDrop(label, mirrorDropCircuitOpen)
		return
	}
	var out mirrorOutcome
	out.backend = b.Label()
	span.SetAttributes(backendAttrs(b)...)
	// Deferred, so even a panic reports the attempt — as a failure — to
	// the breaker, freeing its Half-Open trial slot, to the auto_disable
	// guard, and on the span. The panic then goes on to the pool, which
	// contains and logs it.
	defer func() {
		v := recover()
		if v != nil {
			out.err = errMirrorPanic
		}
		if cb != nil {
			cb.Report(!out.failed())
		}
		mr.state.Guard().RecordResult(out.failed())
		traceMirrorOutcome(span, out)
		r.recordMirrorOutcome(label, out)
		if v != nil {
			panic(v)
		}
	}()
	rewriteToBackend(req, b.Target())
	tracing.Inject(ctx, req.Header)
	release := b.Acquire()
	defer release()

	start := time.Now()
	resp, err := b.Settings().Transport.RoundTrip(req)
	out.latency = time.Since(start)
	if err != nil {
		out.err = mirrorError(ctx, err)
		return
	}
	out.status = resp.StatusCode
	if mr.comparer == nil || primary == nil {
		_, err = io.CopyN(io.Discard, resp.Body, mirrorDrainLimit)
		_ = resp.Body.Close()
		if err != nil && !errors.Is(err, io.EOF) {
			out.err = mirrorError(ctx, err)
		}
		return
	}

	limit := mr.comparer.MaxBody()
	body, size, truncated, err := mirror.ReadCapped(io.LimitReader(resp.Body, limit+1), limit)
	_ = resp.Body.Close()
	if err != nil {
		out.err = mirrorError(ctx, err)
		return // a body cut short can't be compared
	}
	if truncated && resp.ContentLength > size {
		size = resp.ContentLength
	}
	shadow := &mirror.Response{
		Status: resp.StatusCode, Header: resp.Header, Body: body,
		Size: size, Truncated: truncated, Latency: out.latency,
	}
	r.compareMirror(label, mr, snap, id, out.backend, variant, primary, shadow)
}

// compareMirror compares a mirrored response with the primary's, counts
// the outcome, and keeps a redacted record of a mismatch.
func (r *Router) compareMirror(label string, mr *mirrorRoute, snap *mirror.Snapshot, id, backend, variant string, primary, shadow *mirror.Response) {
	res := mr.comparer.Compare(primary, shadow)
	mr.state.CountCompare(res)
	r.recordMirrorCompare(label, res)
	if res.Match() {
		return
	}
	d := mirror.NewDiff(mirror.DiffInfo{
		MirrorID: id, Route: label, Backend: backend, Variant: variant,
		Method: snap.Method, Path: snap.URL.Path,
	}, primary, shadow, res)
	mr.state.Diffs().Add(d)
	if mr.logMismatches {
		r.mirrors.LogMismatch(d)
	}
}

// traceMirrorOutcome records out on the mirror span.
func traceMirrorOutcome(span trace.Span, out mirrorOutcome) {
	outcome := "success"
	switch {
	case out.timedOut():
		outcome = "timeout"
	case out.err != nil:
		outcome = "error"
	case out.status >= 500:
		outcome = "status"
	}
	span.SetAttributes(tracing.AttrMirrorOutcome.String(outcome))
	if out.status != 0 {
		span.SetAttributes(tracing.AttrHTTPStatus.Int(out.status))
	}
	if outcome != "success" {
		if out.err != nil {
			span.SetAttributes(tracing.AttrErrorType.String(tracing.ErrorType(out.err)))
		}
		tracing.Fail(span, outcome)
	}
}

// mirrorError is err, from a mirrored request under ctx, as a timeout
// when the mirror's timeout is what ended it.
func mirrorError(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && !errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", context.DeadlineExceeded, err)
	}
	return err
}
