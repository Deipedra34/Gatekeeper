package mirror

import (
	"context"
	"fmt"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"gatekeeper/internal/accesscontrol"
	"gatekeeper/internal/circuitbreaker"
	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
)

// retireGrace is added to a route's mirror timeout to bound how long a
// pool a reload replaced may keep finishing its work: its queue and its
// in-flight requests, which are never dropped by the reload itself.
const retireGrace = time.Second

// Mismatch log rate limit, shared by every route: a burst of
// mismatchLogBurst lines, then one per mismatchLogInterval. Lines over it
// are dropped and counted in the next line that gets through; the diff
// buffer and the metrics still see every mismatch.
const (
	mismatchLogInterval = 2 * time.Second
	mismatchLogBurst    = 5
)

// Hub owns every route's mirror worker pool and the mirror state that
// outlives a config reload: the auto_disable guard, the shadow backends'
// circuit breakers, the compare counts, and the recent mismatches. The
// gateway keeps one Hub for its whole life, like the WebSocket hub, and
// each router it builds takes a Generation of it.
type Hub struct {
	logger      *log.Logger
	mismatchLog *accesscontrol.LogThrottle

	mu       sync.Mutex
	live     map[string]*RouteState
	retiring map[*Pool]struct{}
	closed   bool
	wg       sync.WaitGroup
}

// NewHub returns an empty hub logging to logger (log.Default() if nil).
func NewHub(logger *log.Logger) *Hub {
	if logger == nil {
		logger = log.Default()
	}
	return &Hub{
		logger:      logger,
		mismatchLog: accesscontrol.NewLogThrottle(logger, mismatchLogInterval, mismatchLogBurst),
		live:        map[string]*RouteState{},
		retiring:    map[*Pool]struct{}{},
	}
}

// LogMismatch logs d's one-line summary, rate limited across every
// route.
func (h *Hub) LogMismatch(d Diff) {
	h.mismatchLog.Printf("%s", d.Summary())
}

// RouteState is one mirroring route's state.
type RouteState struct {
	label string
	cfg   config.RouteMirror

	pool    *Pool
	poolKey string

	guard    *Guard
	guardKey string

	// diffs is nil when the route doesn't compare responses.
	diffs *DiffRing

	// breakers are the shadow backends' circuit breakers in use, by
	// target and configuration; inherited are the previous generation's,
	// reused when a target and its configuration are unchanged.
	breakersMu sync.Mutex
	breakers   map[string]shadowBreaker
	inherited  map[string]shadowBreaker

	matches, mismatches, skipped atomic.Uint64
}

// Label returns the route's label.
func (s *RouteState) Label() string { return s.label }

// Config returns the route's mirror settings.
func (s *RouteState) Config() config.RouteMirror { return s.cfg }

// Pool returns the route's worker pool.
func (s *RouteState) Pool() *Pool { return s.pool }

// Guard returns the route's auto_disable guard; nil without one.
func (s *RouteState) Guard() *Guard { return s.guard }

// Diffs returns the route's recent mismatches; nil when it doesn't
// compare responses.
func (s *RouteState) Diffs() *DiffRing { return s.diffs }

// CountCompare counts one comparison's outcome for the admin API.
func (s *RouteState) CountCompare(res Result) {
	switch {
	case res.Skipped():
		s.skipped.Add(1)
	case res.Match():
		s.matches.Add(1)
	default:
		s.mismatches.Add(1)
	}
}

// CompareCounts returns how many comparisons matched, mismatched, and
// were skipped since the route started comparing.
func (s *RouteState) CompareCounts() (matches, mismatches, skipped uint64) {
	return s.matches.Load(), s.mismatches.Load(), s.skipped.Load()
}

// shadowBreaker is one shadow backend's circuit breaker.
type shadowBreaker struct {
	target string
	cb     *circuitbreaker.CircuitBreaker
}

// Breaker returns the circuit breaker of the shadow backend target,
// creating it with build when there's none for this configuration (key)
// yet. A breaker survives reloads that leave its target and key alone,
// state included; one a reload no longer asks for is forgotten.
func (s *RouteState) Breaker(target, key string, build func() *circuitbreaker.CircuitBreaker) *circuitbreaker.CircuitBreaker {
	s.breakersMu.Lock()
	defer s.breakersMu.Unlock()
	id := target + "\x00" + key
	if b, ok := s.breakers[id]; ok {
		return b.cb
	}
	b, ok := s.inherited[id]
	if !ok {
		b = shadowBreaker{target: target, cb: build()}
	}
	s.breakers[id] = b
	return b.cb
}

// Generation is the set of route states one router uses. A router built
// for a reload prepares its own, sharing what it can with the live one,
// and only Activate makes it live.
type Generation struct {
	hub    *Hub
	routes map[string]*RouteState
	// fresh are pools created for this generation, stopped by Discard.
	fresh []*Pool
	done  bool
}

// Prepare starts a new generation.
func (h *Hub) Prepare() *Generation {
	return &Generation{hub: h, routes: map[string]*RouteState{}}
}

// Route returns the state of the mirroring route label, configured by
// cfg: the live route's pool, guard, breakers, and diffs where their
// settings are unchanged, new ones otherwise.
func (g *Generation) Route(label string, cfg config.RouteMirror) *RouteState {
	h := g.hub
	h.mu.Lock()
	prev := h.live[label]
	h.mu.Unlock()

	s := &RouteState{label: label, cfg: cfg, breakers: map[string]shadowBreaker{}}
	s.poolKey = fmt.Sprintf("%d/%d", cfg.MaxConcurrent, cfg.QueueSize)
	if prev != nil && prev.poolKey == s.poolKey {
		s.pool = prev.pool
	} else {
		s.pool = NewPool(cfg.MaxConcurrent, cfg.QueueSize, WithPanicHandler(func(v any) {
			h.logger.Printf("mirror: route %s: recovered from a panic in a mirrored request: %v", label, v)
		}))
		g.fresh = append(g.fresh, s.pool)
	}

	if cfg.AutoDisable != nil {
		s.guardKey = fmt.Sprintf("%+v", *cfg.AutoDisable)
	}
	if prev != nil && prev.guardKey == s.guardKey {
		s.guard = prev.guard
	} else {
		cooldown := time.Duration(0)
		if cfg.AutoDisable != nil {
			cooldown = cfg.AutoDisable.Cooldown.Duration
		}
		s.guard = NewGuard(cfg.AutoDisable, func(paused bool, reason string) {
			if paused {
				h.logger.Printf("mirror: WARNING: route %s: mirroring paused for %s: the %s of mirrored requests reached its auto_disable threshold", label, cooldown, reasonText(reason))
				return
			}
			h.logger.Printf("mirror: route %s: mirroring resumed after the auto_disable cooldown", label)
		})
	}

	if prev != nil {
		prev.breakersMu.Lock()
		s.inherited = prev.breakers
		prev.breakersMu.Unlock()
		s.matches.Store(prev.matches.Load())
		s.mismatches.Store(prev.mismatches.Load())
		s.skipped.Store(prev.skipped.Load())
	}
	if cfg.CompareEnabled() {
		size := cfg.Compare.DiffBufferSize
		if prev != nil && prev.diffs != nil {
			s.diffs = prev.diffs.Resized(size)
		} else {
			s.diffs = NewDiffRing(size)
		}
	}
	g.routes[label] = s
	return s
}

func reasonText(reason string) string {
	if reason == PauseDropRate {
		return "queue drop rate"
	}
	return "error rate"
}

// Activate makes g the live generation. Pools the previous generation
// used that g doesn't are retired: they take no new work, but finish
// what they queued and started (within their timeout and a second), so
// a reload never drops an in-flight mirrored request.
func (g *Generation) Activate() {
	if g.done {
		return
	}
	g.done = true
	h := g.hub
	h.mu.Lock()
	inUse := map[*Pool]bool{}
	for _, s := range g.routes {
		inUse[s.pool] = true
	}
	var retire []*RouteState
	for _, s := range h.live {
		if !inUse[s.pool] {
			retire = append(retire, s)
		}
	}
	h.live = g.routes
	closed := h.closed
	h.mu.Unlock()

	if closed {
		// Shut down already: nothing new gets to run.
		for _, s := range g.routes {
			s.pool.Stop()
		}
	}
	for _, s := range retire {
		h.retire(s.pool, s.cfg.Timeout.Duration+retireGrace)
	}
}

// Discard abandons g, which never went live: the pools created for it
// are stopped, and the live generation is left as it was.
func (g *Generation) Discard() {
	if g.done {
		return
	}
	g.done = true
	for _, p := range g.fresh {
		p.Stop()
	}
}

// retire closes p: it takes nothing new from now on, and its work gets up
// to grace, in the background, to finish.
func (h *Hub) retire(p *Pool, grace time.Duration) {
	p.stopTaking()
	h.mu.Lock()
	h.retiring[p] = struct{}{}
	h.wg.Add(1)
	h.mu.Unlock()
	go func() {
		defer h.wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), grace)
		defer cancel()
		_ = p.Close(ctx)
		h.mu.Lock()
		delete(h.retiring, p)
		h.mu.Unlock()
	}()
}

// Route returns the live state of the mirroring route label.
func (h *Hub) Route(label string) (*RouteState, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.live[label]
	return s, ok
}

// Routes returns the live mirroring routes' states, by label.
func (h *Hub) Routes() []*RouteState {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*RouteState, 0, len(h.live))
	for _, s := range h.live {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].label < out[j].label })
	return out
}

// States returns the live mirroring routes' state for /metrics: queue
// depth, mirrored requests in flight, whether auto_disable has paused
// mirroring, and each shadow backend's circuit breaker.
func (h *Hub) States() []metrics.MirrorState {
	routes := h.Routes()
	out := make([]metrics.MirrorState, 0, len(routes))
	for _, s := range routes {
		st := metrics.MirrorState{
			Route:        s.label,
			QueueDepth:   s.pool.Depth(),
			InFlight:     s.pool.Running(),
			AutoDisabled: s.guard.Paused(),
		}
		s.breakersMu.Lock()
		for _, b := range s.breakers {
			st.Breakers = append(st.Breakers, metrics.MirrorBreaker{Backend: b.target, State: int(b.cb.State())})
		}
		s.breakersMu.Unlock()
		sort.Slice(st.Breakers, func(i, j int) bool { return st.Breakers[i].Backend < st.Breakers[j].Backend })
		out = append(out, st)
	}
	return out
}

// Shutdown stops every pool taking work and lets queued and in-flight
// mirrored requests finish until ctx is done, then cancels the rest. It
// returns once every worker has exited: nil if all finished in time,
// ctx's error otherwise.
func (h *Hub) Shutdown(ctx context.Context) error {
	h.mu.Lock()
	h.closed = true
	pools := map[*Pool]bool{}
	for _, s := range h.live {
		pools[s.pool] = true
	}
	for p := range h.retiring {
		pools[p] = true
	}
	h.mu.Unlock()

	errs := make(chan error, len(pools))
	for p := range pools {
		go func() { errs <- p.Close(ctx) }()
	}
	var err error
	for range pools {
		if e := <-errs; e != nil {
			err = e
		}
	}
	h.wg.Wait()
	return err
}

// Close shuts the hub down at once, cancelling whatever is still queued
// or running.
func (h *Hub) Close() {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = h.Shutdown(ctx)
}
