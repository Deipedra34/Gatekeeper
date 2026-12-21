package lb

import (
	"log"
	"net/url"
	"sync"
	"time"
)

// Set is the backends one router uses, across all its routes. Building a
// Set from the previous router's reuses every backend whose route and
// target are unchanged — keeping its health, circuit breaker, and
// in-flight count — with its new settings staged until Activate, so a
// reload that fails part-way leaves the live backends untouched.
type Set struct {
	registry *Registry
	logger   *log.Logger

	// mu guards everything below: service discovery adds and removes
	// backends while the set is live.
	mu      sync.Mutex
	prev    map[string]*Backend // the previous set's backends: reuse candidates
	byKey   map[string]*Backend // this set's backends
	created map[*Backend]bool   // backends this set created (vs reused)
	pools   []*Pool
	active  bool
}

func backendKey(route string, target *url.URL) string {
	return route + "\x00" + target.String()
}

// NewSet starts a Set; prev (may be nil) is the set it will replace.
func NewSet(reg *Registry, prev *Set, logger *log.Logger) *Set {
	if logger == nil {
		logger = log.Default()
	}
	s := &Set{registry: reg, logger: logger, prev: map[string]*Backend{}, byKey: map[string]*Backend{}, created: map[*Backend]bool{}}
	if prev != nil {
		prev.mu.Lock()
		for k, b := range prev.byKey {
			s.prev[k] = b
		}
		prev.mu.Unlock()
	}
	return s
}

// Backend returns the backend for target on route, reusing the previous
// set's when there is one. build receives the reused backend's current
// settings (nil for a new backend) and returns the settings to use.
func (s *Set) Backend(route string, target *url.URL, build func(prev *Settings) (Settings, error)) (*Backend, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.backendLocked(route, target, build)
}

func (s *Set) backendLocked(route string, target *url.URL, build func(prev *Settings) (Settings, error)) (*Backend, error) {
	k := backendKey(route, target)
	if b, ok := s.byKey[k]; ok {
		return b, nil // the same route and target listed twice
	}
	if b, ok := s.prev[k]; ok && !b.Draining() {
		settings, err := build(b.Settings())
		if err != nil {
			return nil, err
		}
		b.stage(settings)
		s.byKey[k] = b
		return b, nil
	}
	settings, err := build(nil)
	if err != nil {
		return nil, err
	}
	b := NewBackend(route, target, settings)
	s.byKey[k] = b
	s.created[b] = true
	s.registry.add(b)
	return b, nil
}

// AddPool records a pool built over this set's backends.
func (s *Set) AddPool(p *Pool) {
	s.mu.Lock()
	s.pools = append(s.pools, p)
	s.mu.Unlock()
}

// Discovered returns the backend for a discovered instance at target on
// route, like Backend. Once the set is live, a new backend starts with
// slowStart (see Backend.SlowStart) and its settings apply at once;
// while the set is being built for a reload, a backend the previous set
// has is reused with its health, breaker, and in-flight count.
func (s *Set) Discovered(route string, target *url.URL, slowStart time.Duration, build func(prev *Settings) (Settings, error)) (*Backend, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active {
		return s.backendLocked(route, target, build)
	}
	k := backendKey(route, target)
	if b, ok := s.byKey[k]; ok {
		return b, nil
	}
	settings, err := build(nil)
	if err != nil {
		return nil, err
	}
	b := NewBackend(route, target, settings)
	b.SlowStart(slowStart)
	s.byKey[k] = b
	s.created[b] = true
	s.registry.add(b)
	return b, nil
}

// Remove takes a backend service discovery no longer reports out of the
// set: it gets no new traffic, its requests in flight get its drain
// timeout to finish, and it's then forgotten. A backend already draining
// is just dropped from the set.
func (s *Set) Remove(b *Backend) {
	s.mu.Lock()
	k := backendKey(b.Route(), b.Target())
	if s.byKey[k] == b {
		delete(s.byKey, k)
		delete(s.created, b)
	}
	s.mu.Unlock()
	if b.draining.Swap(true) {
		return
	}
	go s.drainAndForget(b, "no longer discovered")
}

// Activate commits staged settings and starts health checking. Call it
// once the router using the set is about to serve traffic.
func (s *Set) Activate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active {
		return
	}
	s.active = true
	for _, b := range s.byKey {
		if !s.created[b] {
			b.commit()
		}
	}
	for _, p := range s.pools {
		p.Start()
	}
}

// Discard abandons a set that never went live (a reload that failed):
// reused backends keep their current settings, new ones are forgotten.
func (s *Set) Discard() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.byKey {
		if s.created[b] {
			s.registry.remove(b)
			b.cancel()
		} else {
			b.discardStaged()
		}
	}
}

// Retire takes this set out of service in favour of next: health checks
// stop, and every backend next doesn't reuse drains — no new traffic,
// in-flight work given its drain timeout — and is then forgotten.
func (s *Set) Retire(next *Set) {
	s.mu.Lock()
	pools := s.pools
	s.mu.Unlock()
	for _, p := range pools {
		p.Stop()
	}
	keep := map[*Backend]bool{}
	if next != nil {
		next.mu.Lock()
		for _, b := range next.byKey {
			keep[b] = true
		}
		next.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.byKey {
		if keep[b] {
			continue
		}
		// Marked before returning, so the moment the reload completes
		// the backend reads as draining everywhere (including /metrics).
		if b.draining.Swap(true) {
			continue // already draining: discovery removed it
		}
		go s.drainAndForget(b, "removed from config")
	}
}

func (s *Set) drainAndForget(b *Backend, why string) {
	timeout := b.Settings().DrainTimeout
	s.logger.Printf("lb: route %s: backend %s %s, draining (up to %s)", b.Route(), b.Label(), why, timeout)
	if forced := b.Drain(timeout); forced {
		s.logger.Printf("lb: route %s: backend %s did not drain within %s, cancelled its remaining requests", b.Route(), b.Label(), timeout)
	} else {
		s.logger.Printf("lb: route %s: backend %s drained", b.Route(), b.Label())
	}
	s.registry.remove(b)
}

// Close stops health checking and forgets every backend (shutdown).
func (s *Set) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.pools {
		p.Stop()
	}
	for _, b := range s.byKey {
		s.registry.remove(b)
	}
}
