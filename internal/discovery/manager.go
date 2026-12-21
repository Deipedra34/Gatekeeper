package discovery

import (
	"context"
	"errors"
	"fmt"
	"log"
	"reflect"
	"sort"
	"sync"
	"time"

	"gatekeeper/internal/config"
)

// DefaultInitialWait bounds how long building a config waits for new
// groups' first results, so a gateway starts with its discovered
// backends in place when the registry answers promptly, and starts
// anyway (on static backends, or none) when it doesn't.
const DefaultInitialWait = 5 * time.Second

// GroupSpec describes one backend group that uses discovery.
type GroupSpec struct {
	// Name identifies the group: its route's label, with "#variant=<name>"
	// or "#mirror" appended for a split variant or a mirror's shadows.
	Name   string
	Config config.DiscoveryConfig
}

// Manager runs every discovery group. It outlives config reloads: a
// group whose name and settings a reload leaves unchanged keeps running,
// with its instances, through the reload.
type Manager struct {
	logger      *log.Logger
	initialWait time.Duration
	obs         Observer

	mu     sync.Mutex
	live   map[string]*Group
	closed bool
}

// ManagerOption customizes a Manager.
type ManagerOption func(*Manager)

// WithInitialWait sets how long Prepare waits for new groups' first
// results (DefaultInitialWait by default).
func WithInitialWait(d time.Duration) ManagerOption {
	return func(m *Manager) { m.initialWait = d }
}

// WithObserver tells obs what the manager's groups do, for metrics.
func WithObserver(obs Observer) ManagerOption {
	return func(m *Manager) { m.obs = obs }
}

// NewManager returns a manager with no groups.
func NewManager(logger *log.Logger, opts ...ManagerOption) *Manager {
	if logger == nil {
		logger = log.Default()
	}
	m := &Manager{logger: logger, initialWait: DefaultInitialWait, live: map[string]*Group{}}
	for _, opt := range opts {
		opt(m)
	}
	if m.obs == nil {
		m.obs = nopObserver{}
	}
	return m
}

// Generation is the set of groups one config uses, between Prepare and
// Activate (or Discard).
type Generation struct {
	m       *Manager
	groups  map[string]*Group
	created []*Group
}

// Prepare starts the groups specs describe that aren't already running
// with the same settings, waits a little for their first results (see
// WithInitialWait), and returns the generation. Nothing changes for the
// running config until Activate.
func (m *Manager) Prepare(specs []GroupSpec) (*Generation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, fmt.Errorf("discovery: manager is closed")
	}
	gen := &Generation{m: m, groups: map[string]*Group{}}
	for _, spec := range specs {
		if _, dup := gen.groups[spec.Name]; dup {
			gen.discardLocked()
			return nil, fmt.Errorf("discovery: group %s is configured twice", spec.Name)
		}
		if g, ok := m.live[spec.Name]; ok && reflect.DeepEqual(g.cfg, spec.Config) {
			gen.groups[spec.Name] = g
			continue
		}
		cfg := spec.Config
		src, err := NewSource(&cfg, Env{Group: spec.Name, Logger: m.logger, Observer: m.obs})
		if err != nil {
			gen.discardLocked()
			return nil, fmt.Errorf("discovery: group %s: %w", spec.Name, err)
		}
		g, err := newGroup(spec.Name, cfg, src, m.obs, m.logger)
		if err != nil {
			gen.discardLocked()
			return nil, fmt.Errorf("discovery: group %s: %w", spec.Name, err)
		}
		g.start()
		gen.groups[spec.Name] = g
		gen.created = append(gen.created, g)
	}
	if len(gen.created) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), m.initialWait)
		var wg sync.WaitGroup
		for _, g := range gen.created {
			wg.Add(1)
			go func() {
				defer wg.Done()
				g.waitFirst(ctx)
			}()
		}
		wg.Wait()
		cancel()
	}
	return gen, nil
}

// Group returns the generation's group called name.
func (gen *Generation) Group(name string) (*Group, bool) {
	g, ok := gen.groups[name]
	return g, ok
}

// Activate makes the generation's groups the live ones and stops the
// groups it no longer uses.
func (gen *Generation) Activate() {
	m := gen.m
	m.mu.Lock()
	old := m.live
	m.live = gen.groups
	m.mu.Unlock()
	for name, g := range old {
		if gen.groups[name] != g {
			g.stop()
		}
		if _, kept := gen.groups[name]; !kept {
			m.obs.Stopped(name, g.cfg.Type)
		}
	}
}

// Discard stops the groups the generation started; the live ones are
// left alone.
func (gen *Generation) Discard() {
	gen.m.mu.Lock()
	defer gen.m.mu.Unlock()
	gen.discardLocked()
}

func (gen *Generation) discardLocked() {
	for _, g := range gen.created {
		g.stop()
		if _, live := gen.m.live[g.name]; !live {
			gen.m.obs.Stopped(g.name, g.cfg.Type)
		}
	}
	gen.created = nil
}

// Group returns the live group called name.
func (m *Manager) Group(name string) (*Group, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.live[name]
	return g, ok
}

// Groups returns the live groups, sorted by name.
func (m *Manager) Groups() []*Group {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Group, 0, len(m.live))
	for _, g := range m.live {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// ErrUnknownGroup is returned by Refresh for a group that isn't live.
var ErrUnknownGroup = errors.New("discovery: no such group")

// Refresh forces the live group called name to look again, and waits
// until ctx ends for the result.
func (m *Manager) Refresh(ctx context.Context, name string) (Status, error) {
	g, ok := m.Group(name)
	if !ok {
		return Status{}, ErrUnknownGroup
	}
	return g.Refresh(ctx)
}

// Close stops every group (shutdown). Prepare fails afterwards.
func (m *Manager) Close() {
	m.mu.Lock()
	live := m.live
	m.live = map[string]*Group{}
	m.closed = true
	m.mu.Unlock()
	for name, g := range live {
		g.stop()
		m.obs.Stopped(name, g.cfg.Type)
	}
}
