package discovery

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"sync"
	"time"

	"gatekeeper/internal/accesscontrol"
	"gatekeeper/internal/config"
)

// Change and failure logs are rate limited per group: a flapping
// registry or a failing resolver can't flood the log.
const (
	changeLogInterval = 10 * time.Second
	changeLogBurst    = 5
)

// ErrEmptyRefused is a group's last error after it refused an empty
// result (allow_empty is off).
var ErrEmptyRefused = errors.New("discovery: empty result refused (allow_empty is false); keeping the current backends")

// State is what a group's load balancer pools should serve.
type State struct {
	// Instances are the discovered instances in use, normalized.
	Instances []Instance
	// Static reports whether the group's static backends are in use too:
	// until the first successful discovery, and, with
	// fallback_to_static, while discovery is failing.
	Static bool
}

// describe says what the state serves, for the log.
func (s State) describe() string {
	switch {
	case len(s.Instances) > 0 && s.Static:
		return fmt.Sprintf("%d discovered instances and the static backends", len(s.Instances))
	case len(s.Instances) > 0:
		return fmt.Sprintf("%d discovered instances", len(s.Instances))
	case s.Static:
		return "the static backends"
	default:
		return "no backends"
	}
}

func (s State) equal(o State) bool {
	return s.Static == o.Static && Compare(s.Instances, o.Instances).Empty()
}

// Status is a group's state and history, for the admin API.
type Status struct {
	Group       string
	Type        string
	State       State
	LastRefresh time.Time
	LastSuccess time.Time
	LastError   string
	Refreshes   uint64
	Failures    uint64
	// EmptyRejected counts empty results refused; Rejected counts
	// refused addresses by reason.
	EmptyRejected uint64
	Rejected      map[string]uint64
}

// Group keeps one backend group's instances in step with its source.
type Group struct {
	name   string
	cfg    config.DiscoveryConfig
	source Source
	policy *AddressPolicy
	obs    Observer
	log    *accesscontrol.LogThrottle

	mu          sync.Mutex
	state       State
	succeeded   bool
	lastRefresh time.Time
	lastSuccess time.Time
	lastErr     error
	refreshes   uint64
	failures    uint64
	empty       uint64
	rejected    map[string]uint64
	subs        map[int]func(State)
	nextSub     int

	// refresh asks the source to look again now; tick is replaced at
	// every result and closed once the result is handled, for Refresh to
	// wait on.
	refresh chan struct{}
	tick    chan struct{}

	first     chan struct{}
	firstOnce sync.Once
	cancel    context.CancelFunc
	done      chan struct{}
}

// newGroup builds a group named name over src, not yet running.
func newGroup(name string, cfg config.DiscoveryConfig, src Source, obs Observer, logger *log.Logger) (*Group, error) {
	policy, err := NewAddressPolicy(cfg.AllowedCIDRs)
	if err != nil {
		return nil, err
	}
	if obs == nil {
		obs = nopObserver{}
	}
	return &Group{
		name: name, cfg: cfg, source: src, policy: policy, obs: obs,
		log:      accesscontrol.NewLogThrottle(logger, changeLogInterval, changeLogBurst),
		state:    State{Static: true},
		rejected: map[string]uint64{},
		subs:     map[int]func(State){},
		refresh:  make(chan struct{}, 1),
		tick:     make(chan struct{}),
		first:    make(chan struct{}),
		done:     make(chan struct{}),
	}, nil
}

// Name returns the group's name.
func (g *Group) Name() string { return g.name }

// Config returns the group's discovery config.
func (g *Group) Config() config.DiscoveryConfig { return g.cfg }

// start runs the source in the background.
func (g *Group) start() {
	ctx, cancel := context.WithCancel(context.Background())
	g.cancel = cancel
	go func() {
		defer close(g.done)
		g.source.Run(ctx, g.refresh, g.handle)
	}()
}

// stop ends the source and waits for it to return.
func (g *Group) stop() {
	if g.cancel == nil {
		return
	}
	g.cancel()
	<-g.done
}

// waitFirst waits until the source's first result is in, or ctx ends.
func (g *Group) waitFirst(ctx context.Context) {
	select {
	case <-g.first:
	case <-ctx.Done():
	}
}

// State returns what the group's pools should serve now.
func (g *Group) State() State {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state
}

// Subscribe calls fn with every new state from now on and returns the
// current one; cancel stops the calls. fn runs on the group's goroutine,
// one call at a time, and must not block.
func (g *Group) Subscribe(fn func(State)) (current State, cancel func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	id := g.nextSub
	g.nextSub++
	g.subs[id] = fn
	return g.state, func() {
		g.mu.Lock()
		delete(g.subs, id)
		g.mu.Unlock()
	}
}

// Refresh asks the source to look again at once and waits, until ctx
// ends, for the result. It returns the group's status afterwards.
func (g *Group) Refresh(ctx context.Context) (Status, error) {
	g.mu.Lock()
	tick := g.tick
	g.mu.Unlock()
	select {
	case g.refresh <- struct{}{}:
	default: // a refresh is already pending
	}
	select {
	case <-tick:
		return g.Status(), nil
	case <-g.done:
		return g.Status(), fmt.Errorf("discovery: group %s is stopped", g.name)
	case <-ctx.Done():
		return g.Status(), ctx.Err()
	}
}

// Status returns the group's state and history.
func (g *Group) Status() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := Status{
		Group: g.name, Type: g.cfg.Type, State: g.state,
		LastRefresh: g.lastRefresh, LastSuccess: g.lastSuccess,
		Refreshes: g.refreshes, Failures: g.failures, EmptyRejected: g.empty,
		Rejected: make(map[string]uint64, len(g.rejected)),
	}
	if g.lastErr != nil {
		st.LastError = g.lastErr.Error()
	}
	for k, v := range g.rejected {
		st.Rejected[k] = v
	}
	return st
}

// handle applies one source result:
//
//   - an error keeps the current instances (adding the static backends
//     with fallback_to_static);
//   - a result that is empty once refused addresses are dropped (or an
//     error past the source's stale period) empties the group only with
//     allow_empty, and is otherwise refused, keeping the current
//     instances;
//   - anything else replaces the instances, capped at max_instances.
func (g *Group) handle(u Update) {
	now := time.Now()
	g.mu.Lock()
	g.lastRefresh = now
	g.refreshes++
	next := g.state
	if u.Err != nil {
		g.failures++
		g.lastErr = u.Err
	}
	switch {
	case u.Err != nil && !u.Expired:
		next.Static = g.cfg.FallbackToStatic || !g.succeeded
	default:
		insts := g.filterLocked(u.Instances)
		switch {
		case len(insts) > 0:
			next = State{Instances: insts}
			g.succeeded, g.lastSuccess, g.lastErr = true, now, nil
		case g.cfg.AllowEmpty:
			next = State{Static: g.cfg.FallbackToStatic}
			g.succeeded = true
			if u.Err == nil {
				g.lastSuccess, g.lastErr = now, nil
			}
		default:
			g.empty++
			g.obs.EmptyRejected(g.name, g.cfg.Type)
			if u.Err == nil {
				g.lastErr = ErrEmptyRefused
			}
			next.Static = g.cfg.FallbackToStatic || !g.succeeded
		}
	}
	ok := g.lastSuccess.Equal(now)
	failure := g.lastErr
	// The result counts as handled (for Refresh) only once metrics and
	// subscribers have it, so a forced refresh returns with the pools
	// already serving its outcome.
	tick := g.tick
	g.tick = make(chan struct{})
	var subs []func(State)
	var diff Diff
	changed := !next.equal(g.state)
	if changed {
		diff = Compare(g.state.Instances, next.Instances)
		g.state = next
		for _, fn := range g.subs {
			subs = append(subs, fn)
		}
	}
	g.mu.Unlock()
	g.obs.Refreshed(g.name, g.cfg.Type, ok, now)
	if changed {
		g.obs.Changed(g.name, g.cfg.Type, len(next.Instances), len(diff.Added), len(diff.Removed))
		if !diff.Empty() {
			g.log.Printf("discovery: group %s (%s): instances changed: %s (%d now)", g.name, g.cfg.Type, diff, len(next.Instances))
		}
	}
	if !ok {
		g.log.Printf("discovery: group %s (%s): %v; serving %s", g.name, g.cfg.Type, failure, next.describe())
	}
	for _, fn := range subs {
		fn(next)
	}
	close(tick)
	g.firstOnce.Do(func() { close(g.first) })
}

// filterLocked drops addresses the policy refuses, normalizes the rest,
// and keeps at most max_instances of them.
func (g *Group) filterLocked(in []Instance) []Instance {
	ok := make([]Instance, 0, len(in))
	for _, inst := range in {
		addr, reason := g.policy.Check(inst.Address)
		if reason != "" {
			g.rejected[reason]++
			g.obs.AddressRejected(g.name, g.cfg.Type, reason)
			continue
		}
		inst.Address = addr
		inst.Tags = slices.Clone(inst.Tags)
		ok = append(ok, inst)
	}
	ok = Normalize(ok)
	if len(ok) > g.cfg.MaxInstances {
		ok = ok[:g.cfg.MaxInstances]
	}
	return ok
}
