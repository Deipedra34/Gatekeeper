package proxy

import (
	"log"
	"net/url"
	"sync"

	"go.opentelemetry.io/otel/attribute"

	"gatekeeper/internal/config"
	"gatekeeper/internal/discovery"
	"gatekeeper/internal/lb"
	"gatekeeper/internal/tracing"
)

// WithDiscovery runs the router's discovery groups in m instead of a
// manager of its own. The gateway passes one long-lived manager to every
// router it builds, so a reload that leaves a group's settings alone
// keeps it running, with its instances.
func WithDiscovery(m *discovery.Manager) Option {
	return func(r *Router) { r.discovery = m }
}

// backendAttrs returns the span attributes naming b — the backend, and
// the discovery source it came from when service discovery reported it —
// followed by more, in a single allocation whatever the source.
func backendAttrs(b *lb.Backend, more ...attribute.KeyValue) []attribute.KeyValue {
	attrs := make([]attribute.KeyValue, 0, 2+len(more))
	attrs = append(attrs, tracing.AttrBackend.String(b.Label()))
	if src := b.Settings().Source; src != "" {
		attrs = append(attrs, tracing.AttrDiscoverySource.String(src))
	}
	return append(attrs, more...)
}

// Group name suffixes: a route's own group is named by its label.
const (
	variantGroupSuffix = "#variant="
	mirrorGroupSuffix  = "#mirror"
)

// discoverySpecs lists the discovery groups routes use.
func discoverySpecs(routes []config.Route) []discovery.GroupSpec {
	var specs []discovery.GroupSpec
	for _, rt := range routes {
		label := routeLabel(rt)
		if rt.Discovery != nil {
			specs = append(specs, discovery.GroupSpec{Name: label, Config: *rt.Discovery})
		}
		if ts := rt.TrafficSplit; ts != nil {
			for _, v := range ts.Variants {
				if v.Discovery != nil {
					specs = append(specs, discovery.GroupSpec{Name: label + variantGroupSuffix + v.Name, Config: *v.Discovery})
				}
			}
		}
		if rt.MirrorEnabled() && rt.Mirror.Discovery != nil {
			specs = append(specs, discovery.GroupSpec{Name: label + mirrorGroupSuffix, Config: *rt.Mirror.Discovery})
		}
	}
	return specs
}

// dynamicPool keeps a pool's backends in step with a discovery group:
// instances that appear are added (through the backend set, so they get
// a transport, a circuit breaker, health checks and metrics like any
// configured backend), instances that vanish are drained, and the pool's
// backend list is swapped in one step.
type dynamicPool struct {
	group  *discovery.Group
	pool   *lb.Pool
	set    *lb.Set
	route  string
	scheme string
	ramp   config.Duration
	build  func(target *url.URL, weight int) func(prev *lb.Settings) (lb.Settings, error)
	static []*lb.Backend

	mu       sync.Mutex
	current  map[string]*lb.Backend // discovered backends, by address
	isStatic map[*lb.Backend]bool
	cancel   func()
}

func newDynamicPool(group *discovery.Group, set *lb.Set, route, scheme string, ramp config.Duration, static []*lb.Backend,
	build func(target *url.URL, weight int) func(prev *lb.Settings) (lb.Settings, error)) *dynamicPool {
	dp := &dynamicPool{
		group: group, set: set, route: route, scheme: scheme, ramp: ramp, build: build, static: static,
		current: map[string]*lb.Backend{}, isStatic: map[*lb.Backend]bool{},
	}
	for _, b := range static {
		dp.isStatic[b] = true
	}
	return dp
}

// initial returns the backends for the group's current state, for the
// pool to start with.
func (dp *dynamicPool) initial() []*lb.Backend {
	dp.mu.Lock()
	defer dp.mu.Unlock()
	return dp.backendsLocked(dp.group.State())
}

// start follows the group from now on.
func (dp *dynamicPool) start() {
	current, cancel := dp.group.Subscribe(dp.apply)
	dp.mu.Lock()
	dp.cancel = cancel
	dp.mu.Unlock()
	dp.apply(current)
}

// stop stops following the group.
func (dp *dynamicPool) stop() {
	dp.mu.Lock()
	cancel := dp.cancel
	dp.cancel = nil
	dp.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// apply swaps st into the pool.
func (dp *dynamicPool) apply(st discovery.State) {
	dp.mu.Lock()
	defer dp.mu.Unlock()
	dp.pool.SetBackends(dp.backendsLocked(st))
}

// backendsLocked returns the backends for st, adding backends for new
// instances and draining those of instances that are gone.
func (dp *dynamicPool) backendsLocked(st discovery.State) []*lb.Backend {
	next := make(map[string]*lb.Backend, len(st.Instances))
	list := make([]*lb.Backend, 0, len(st.Instances)+len(dp.static))
	listed := map[*lb.Backend]bool{}
	for _, inst := range st.Instances {
		b := dp.current[inst.Address]
		if b == nil || b.Draining() {
			target := &url.URL{Scheme: dp.scheme, Host: inst.Address}
			var err error
			build := dp.build(target, inst.Weight)
			b, err = dp.set.Discovered(dp.route, target, dp.ramp.Duration, func(prev *lb.Settings) (lb.Settings, error) {
				s, err := build(prev)
				s.Source = dp.group.Config().Type
				return s, err
			})
			if err != nil {
				log.Printf("discovery: route %s: can't add backend %s: %v", dp.route, target, err)
				continue
			}
		} else if b.Settings().Weight != inst.Weight {
			b.SetWeight(inst.Weight)
		}
		if listed[b] {
			continue
		}
		listed[b] = true
		list = append(list, b)
		if !dp.isStatic[b] {
			next[inst.Address] = b
		}
	}
	if st.Static {
		for _, b := range dp.static {
			if !listed[b] {
				listed[b] = true
				list = append(list, b)
			}
		}
	}
	for addr, b := range dp.current {
		if next[addr] != b {
			dp.set.Remove(b)
		}
	}
	dp.current = next
	return list
}
