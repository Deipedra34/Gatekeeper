package quota

import (
	"context"
	"log"
	"time"

	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/ratelimiter/store"
)

// Logger is where the engine logs: a rate-limited logger in practice
// (see accesscontrol.LogThrottle), so a client hammering an exhausted
// quota can't flood the log.
type Logger interface {
	Printf(format string, args ...any)
}

// Engine checks requests against the quotas section and counts the ones
// that went through. It's rebuilt on every reload, cheaply: the counters
// live in the store, so a reload that changes a limit applies it to the
// next request, against the usage counted so far.
type Engine struct {
	cfg      config.QuotaConfig
	policy   *policy
	costs    *Costs
	st       store.Store
	counters store.Counters

	now     func() time.Time
	metrics *metrics.Metrics
	log     Logger
}

// Option customises an Engine.
type Option func(*Engine)

// WithClock makes the engine read the time from now: tests use a fake
// clock to cross period boundaries.
func WithClock(now func() time.Time) Option { return func(e *Engine) { e.now = now } }

// WithMetrics makes the engine report to m.
func WithMetrics(m *metrics.Metrics) Option { return func(e *Engine) { e.metrics = m } }

// WithLogger makes the engine log to l.
func WithLogger(l Logger) Option { return func(e *Engine) { e.log = l } }

// New compiles cfg's quotas section, over cfg's routes, into an Engine
// counting in st. It returns nil when quotas are off.
func New(cfg *config.Config, st store.Store, opts ...Option) (*Engine, error) {
	if !cfg.Quotas.Enabled {
		return nil, nil
	}
	loc, err := cfg.Quotas.Location()
	if err != nil {
		return nil, err
	}
	p, err := newPolicy(cfg.Quotas, cfg.Routes, loc)
	if err != nil {
		return nil, err
	}
	e := &Engine{
		cfg: cfg.Quotas, policy: p, costs: NewCosts(cfg.Quotas.Costs),
		st: st, counters: countersFor(st), now: time.Now, log: log.Default(),
	}
	for _, opt := range opts {
		opt(e)
	}
	return e, nil
}

// Config returns the quotas section the engine was built from.
func (e *Engine) Config() config.QuotaConfig { return e.cfg }

// Covers reports whether any quota covers route. Requests on a route it
// doesn't are never looked at.
func (e *Engine) Covers(route string) bool {
	return e != nil && len(e.policy.byRoute[route]) > 0
}

// Check is one period's verdict on a request.
type Check struct {
	// Scope is AccountScope or the group's name.
	Scope  string
	Period string
	// Limit is the period's limit for this client, grants included, and
	// Used how much of it was used before this request.
	Limit, Used int64
	// Reset is when the period's usage next goes down: the end of a
	// calendar window, or when a rolling period's oldest bucket drops
	// out.
	Reset time.Time

	window   Window
	counts   []int64
	key      string
	expireAt time.Time
}

// Remaining is what's left of the limit before this request.
func (c Check) Remaining() int64 { return max(0, c.Limit-c.Used) }

// Decision is the engine's verdict on one request.
type Decision struct {
	Client Client
	Route  string
	// Cost is what the request uses of each quota covering it.
	Cost int64
	// Checks are every period's verdict, in no particular order.
	Checks []Check
	// Exceeded are the checks without room for Cost; the request is
	// refused when there's any.
	Exceeded []Check
	// At is when the request was checked.
	At time.Time
}

// Allowed reports whether every quota had room for the request.
func (d *Decision) Allowed() bool { return len(d.Exceeded) == 0 }

// Binding is the check with the least room left after the request, the
// one the X-Quota-* headers describe. ok is false with no checks.
func (d *Decision) Binding() (Check, bool) {
	var best Check
	found := false
	for _, c := range d.Checks {
		if !found || c.Limit-c.Used < best.Limit-best.Used ||
			(c.Limit-c.Used == best.Limit-best.Used && c.Reset.Before(best.Reset)) {
			best, found = c, true
		}
	}
	return best, found
}

// RetryAt is when a refused request could next get through: once every
// exceeded quota has reset.
func (d *Decision) RetryAt() time.Time {
	var at time.Time
	for _, c := range d.Exceeded {
		if c.Reset.After(at) {
			at = c.Reset
		}
	}
	return at
}

// Check works out whether req, made by client, fits every quota covering
// its route. It returns nil when none applies to this client (its tier
// has no quota there and no override gives it one): nothing is counted
// and no headers are added. It only reads the counters; Commit counts
// the request, once it has gone through.
func (e *Engine) Check(ctx context.Context, req Request, client Client) (*Decision, error) {
	scopes := e.policy.byRoute[req.Route]
	type pending struct {
		scope  *scope
		limits map[string]int64
	}
	var applicable []pending
	for _, sc := range scopes {
		if limits := sc.limitsFor(client); len(limits) > 0 {
			applicable = append(applicable, pending{sc, limits})
		}
	}
	if len(applicable) == 0 {
		return nil, nil
	}
	admin, _, err := e.loadAdmin(ctx, client.ID)
	if err != nil {
		return nil, err
	}
	now := e.now()
	for _, a := range applicable {
		admin.apply(a.scope.name, a.limits, now)
	}

	d := &Decision{Client: client, Route: req.Route, Cost: e.costs.For(req), At: now}
	var keys []string
	for _, a := range applicable {
		for name, limit := range a.limits {
			period := e.policy.periods[name]
			windows := period.Windows(now)
			cur := windows[len(windows)-1]
			c := Check{
				Scope: a.scope.name, Period: name, Limit: limit, window: cur,
				key:      counterKey(name, cur.ID, a.scope.name, client.ID),
				expireAt: expiry(windowSpan(period, cur), e.cfg.Retention.Duration),
			}
			for _, w := range windows {
				keys = append(keys, counterKey(name, w.ID, a.scope.name, client.ID))
			}
			c.counts = make([]int64, len(windows))
			d.Checks = append(d.Checks, c)
		}
	}
	values, err := e.counters.LoadCounters(ctx, keys)
	if err != nil {
		return nil, err
	}
	i := 0
	for k := range d.Checks {
		c := &d.Checks[k]
		for j := range c.counts {
			c.counts[j] = values[i]
			c.Used += values[i]
			i++
		}
		period := e.policy.periods[c.Period]
		c.Reset = period.Reset(now, c.counts, c.Limit, d.Cost)
		if c.Used+d.Cost > c.Limit {
			d.Exceeded = append(d.Exceeded, *c)
		}
	}
	return d, nil
}

// windowSpan is how long a counter for w must live: its window, or for a
// rolling period's bucket, until the bucket drops out of the period.
func windowSpan(p Period, w Window) Window {
	if p.Rolling() {
		w.End = w.Start.Add(time.Duration(p.buckets) * p.bucket)
	}
	return w
}

// Refused records that d's request was refused: counted per tier, route,
// and each period that ran out, and logged, rate-limited.
func (e *Engine) Refused(d *Decision) {
	for _, c := range d.Exceeded {
		if e.metrics != nil {
			e.metrics.QuotaExceeded.WithLabelValues(d.Client.Tier, d.Route, c.Period).Inc()
		}
	}
	c := d.Exceeded[0]
	e.log.Printf("quota: refused client %s (tier %s) on %s: %s quota%s of %d used up until %s",
		d.Client.ID, d.Client.Tier, d.Route, c.Period, scopeSuffix(c.Scope), c.Limit, c.Reset.UTC().Format(time.RFC3339))
}
