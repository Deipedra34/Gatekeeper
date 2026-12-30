package introspection

import (
	"context"
	"errors"
	"sync"
	"time"

	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/singleflight"

	"gatekeeper/internal/circuitbreaker"
	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/ratelimiter"
	"gatekeeper/internal/ratelimiter/store"
	"gatekeeper/internal/tracing"
)

// Where an introspection result came from.
const (
	// SourceCache: a fresh cached result, no call made.
	SourceCache = "hit"
	// SourceEndpoint: the endpoint was asked (a cache miss).
	SourceEndpoint = "miss"
	// SourceNegativeCache: a cached "inactive" (negative_cache_ttl), no
	// call made.
	SourceNegativeCache = "negative_hit"
	// SourceStale: the endpoint couldn't answer, and on_error is
	// stale_while_error: a cached result past its cache_ttl, confirmed
	// active within the last max_stale.
	SourceStale = "stale"
)

// Outcome is the answer about one token.
type Outcome struct {
	Response *Response
	// Source says where it came from (one of the Source constants).
	Source string
}

// Introspector answers "is this token active, and what is it?" for the
// auth middleware: from the cache when it can, from the endpoint when it
// must. It's safe for concurrent use.
type Introspector struct {
	cfg    config.IntrospectionConfig
	client *Client
	store  store.Store
	ns     string
	now    func() time.Time

	// flights collapses concurrent calls about the same token (keyed by
	// its hash) into one; inflight holds the keys of the calls under way,
	// so a request joining one isn't charged a call it doesn't make.
	flights  singleflight.Group
	inflight sync.Map

	// breaker stops calling an endpoint that keeps failing, for a while.
	breaker *circuitbreaker.CircuitBreaker

	// perIP limits the calls one source address can cause. Its counters
	// live in a store of their own, in memory: they're about protecting
	// the authorization server from this instance.
	perIP      ratelimiter.Limiter
	perIPStore *store.MemoryStore

	metrics *metrics.Metrics
	stats   *Stats
}

// ErrRateLimited means the token wasn't introspected because its source
// address has caused too many introspection calls lately.
var ErrRateLimited = errors.New("introspection: too many calls from this address")

// ErrCircuitOpen wraps ErrUnavailable: the endpoint wasn't asked,
// because its circuit breaker is open after repeated failures.
var ErrCircuitOpen = unavailable("circuit breaker open")

// Option customises an Introspector.
type Option func(*Introspector)

// WithMetrics counts calls, cache lookups, and their latency in m.
func WithMetrics(m *metrics.Metrics) Option {
	return func(in *Introspector) { in.metrics = m }
}

// WithStats counts into s, which may outlive this introspector (the
// gateway keeps one across reloads). Without it, the introspector keeps
// stats of its own.
func WithStats(s *Stats) Option {
	return func(in *Introspector) { in.stats = s }
}

// Stats returns the introspector's counts.
func (in *Introspector) Stats() *Stats { return in.stats }

// WithClock replaces time.Now, for tests.
func WithClock(now func() time.Time) Option {
	return func(in *Introspector) { in.now = now }
}

// New builds an Introspector for cfg (defaults are applied), caching in
// st. The client secret is read now.
func New(cfg config.IntrospectionConfig, st store.Store, opts ...Option) (*Introspector, error) {
	cfg = cfg.WithDefaults()
	secret, err := cfg.ClientSecret()
	if err != nil {
		return nil, err
	}
	client, err := NewClient(cfg, secret)
	if err != nil {
		return nil, err
	}
	in := &Introspector{
		cfg:    cfg,
		client: client,
		store:  st,
		ns:     namespace(cfg.Endpoint, cfg.ClientID),
		now:    time.Now,
		breaker: circuitbreaker.New(circuitbreaker.Config{
			FailureThreshold:    cfg.CircuitBreaker.FailureThreshold,
			OpenDuration:        cfg.CircuitBreaker.OpenDuration.Duration,
			HalfOpenMaxRequests: 1,
			SuccessesToClose:    1,
			FailuresToReopen:    1,
		}, nil, ""),
	}
	in.perIPStore = store.NewMemoryStore()
	in.perIP, err = ratelimiter.New("token_bucket", in.perIPStore, ratelimiter.Rule{
		Rate: cfg.PerIPRateLimit.RequestsPerSecond, Burst: cfg.PerIPRateLimit.Burst,
	})
	if err != nil {
		in.perIPStore.Close()
		return nil, err
	}
	for _, opt := range opts {
		opt(in)
	}
	if in.stats == nil {
		in.stats = NewStats()
	}
	return in, nil
}

// Config returns the settings the introspector runs with.
func (in *Introspector) Config() config.IntrospectionConfig { return in.cfg }

// Client returns the endpoint client.
func (in *Introspector) Client() *Client { return in.client }

// BreakerState is the endpoint circuit breaker's state.
func (in *Introspector) BreakerState() circuitbreaker.State { return in.breaker.State() }

// Close releases the endpoint client's connections and the per-address
// limiter's store.
func (in *Introspector) Close() {
	in.client.Close()
	_ = in.perIPStore.Close()
}

// Introspect returns what is known about token: a fresh cached result,
// or the endpoint's answer, which is then cached. Concurrent requests
// with the same uncached token share one call. An error wraps
// ErrUnavailable: the endpoint couldn't answer, so the token's validity
// is unknown.
//
// source is the client's address. A request that would need a call is
// refused with ErrRateLimited once its address is over
// per_ip_rate_limit; cached tokens are never limited.
func (in *Introspector) Introspect(ctx context.Context, token, source string) (Outcome, error) {
	key := cacheKey(in.ns, tokenHash(token))
	prev := load(ctx, in.store, key)
	if e := prev.entry; e != nil && e.fresh(in.now()) {
		if r, err := Parse(e.Body); err == nil {
			source := SourceCache
			if !e.Active {
				source = SourceNegativeCache
			}
			in.countLookup(source)
			return Outcome{Response: r, Source: source}, nil
		}
	}

	// Only a request that would start a call spends the address's
	// allowance; joining one already under way costs the endpoint nothing.
	// Marking it and looking are one step, so of requests arriving together
	// exactly one pays.
	_, joining := in.inflight.LoadOrStore(key, struct{}{})
	if !joining {
		defer in.inflight.Delete(key)
	}
	if !joining && !in.allow(ctx, source) {
		in.stats.rateLimited.Add(1)
		if in.metrics != nil {
			in.metrics.IntrospectionRateLimited.Inc()
		}
		return Outcome{}, ErrRateLimited
	}
	v, err, _ := in.flights.Do(key, func() (any, error) {
		return in.ask(ctx, token, key, prev)
	})
	if err != nil {
		if r := in.stale(prev); r != nil {
			in.countLookup(SourceStale)
			return Outcome{Response: r, Source: SourceStale}, nil
		}
		in.countLookup(SourceEndpoint)
		return Outcome{}, err
	}
	in.countLookup(SourceEndpoint)
	return Outcome{Response: v.(*Response), Source: SourceEndpoint}, nil
}

// traceCall records a call's result (r is nil on failure) on its span.
func traceCall(span trace.Span, r *Response) {
	switch {
	case r == nil:
		span.SetAttributes(tracing.AttrIntrospectionResult.String("error"))
		tracing.Fail(span, "introspection endpoint unavailable")
	case r.Active:
		span.SetAttributes(tracing.AttrIntrospectionResult.String("active"))
	default:
		span.SetAttributes(tracing.AttrIntrospectionResult.String("inactive"))
	}
	span.End()
}

// countLookup counts a lookup answered from source.
func (in *Introspector) countLookup(source string) {
	in.stats.lookup(source)
	if in.metrics != nil {
		in.metrics.IntrospectionCache.WithLabelValues(source).Inc()
	}
}

// countCall counts a call to the endpoint that took took and got r (nil
// on failure).
func (in *Introspector) countCall(r *Response, took time.Duration) {
	if in.metrics == nil {
		return
	}
	result := "error"
	switch {
	case r != nil && r.Active:
		result = "active"
	case r != nil:
		result = "inactive"
	}
	in.metrics.IntrospectionCalls.WithLabelValues(result).Inc()
	in.metrics.IntrospectionDuration.Observe(took.Seconds())
}

// allow spends one of source's introspection calls. A limiter error lets
// the call through: the limit protects the endpoint, and the breaker is
// there too.
func (in *Introspector) allow(ctx context.Context, source string) bool {
	res, err := in.perIP.Allow(ctx, "introspect:"+source)
	return err != nil || res.Allowed
}

// stale returns the cached result to fall back on while the endpoint
// can't answer, or nil: only with on_error stale_while_error, only for a
// token the endpoint said was active, and only within max_stale of when
// it said so. The policy (expiry included) is still checked on it by the
// caller, so a stale answer never outlives the token. With fail_closed,
// nothing is ever accepted without the endpoint's answer.
func (in *Introspector) stale(prev cached) *Response {
	e := prev.entry
	if in.cfg.OnError != config.IntrospectionStaleWhileError || e == nil || !e.Active {
		return nil
	}
	if in.now().UnixNano() >= e.CheckedAt+in.cfg.MaxStale.Duration.Nanoseconds() {
		return nil
	}
	r, err := Parse(e.Body)
	if err != nil {
		return nil
	}
	return r
}

// ask calls the endpoint about token and caches the answer. However many
// requests are waiting on the same token, it runs once for all of them
// (see Introspect): on a context that keeps the first one's values (its
// trace) but not its cancellation, so one client hanging up doesn't fail
// the others. The client's own timeout still bounds it.
//
// While the circuit breaker is open the endpoint isn't called at all.
// Any answer — "inactive" included — counts as a success for it; only
// failing to get one counts against it.
func (in *Introspector) ask(ctx context.Context, token, key string, prev cached) (*Response, error) {
	ctx = context.WithoutCancel(ctx)
	if !in.breaker.Allow() {
		in.stats.breakerRefused.Add(1)
		return nil, ErrCircuitOpen
	}
	start := in.now()
	ctx, span := tracing.Start(ctx, tracing.SpanIntrospection, trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(tracing.AttrServerAddress.String(in.client.Host())))
	body, err := in.client.Call(ctx, token)
	var r *Response
	if err == nil {
		r, err = Parse(body)
	}
	in.breaker.Report(err == nil)
	in.stats.call(r, err, in.now())
	in.countCall(r, in.now().Sub(start))
	traceCall(span, r)
	if err != nil {
		return nil, err
	}
	in.remember(ctx, key, prev, body, r)
	return r, nil
}

// inactiveBody is what's cached for an inactive token: nothing but the
// fact (RFC 7662 says an inactive response carries nothing else of use).
var inactiveBody = []byte(`{"active":false}`)

// remember caches an answer from the endpoint. An inactive token is
// cached only with negative_cache_ttl, and only as "inactive", so the
// same bad token sent again and again costs one call per period.
func (in *Introspector) remember(ctx context.Context, key string, prev cached, body []byte, r *Response) {
	now := in.now()
	if !r.Active {
		ttl := in.cfg.NegativeCacheTTL.Duration
		save(ctx, in.store, key, prev, &entry{
			Body: inactiveBody, Active: false, FreshUntil: now.Add(ttl).UnixNano(), CheckedAt: now.UnixNano(),
		}, ttl)
		return
	}
	fresh := positiveTTL(r, now, in.cfg.CacheTTL.Duration)
	keep := fresh
	if in.cfg.OnError == config.IntrospectionStaleWhileError {
		// Kept past its freshness, as a fallback for an outage: up to
		// max_stale after now, never past the token's expiry.
		if stale := positiveTTL(r, now, in.cfg.MaxStale.Duration); stale > keep {
			keep = stale
		}
	}
	save(ctx, in.store, key, prev, &entry{
		Body: body, Active: true, FreshUntil: now.Add(fresh).UnixNano(), CheckedAt: now.UnixNano(),
	}, keep)
}
