package discovery

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"

	"gatekeeper/internal/config"
)

// Update is one result from a source.
type Update struct {
	// Instances are the instances the source found; empty on an error.
	Instances []Instance
	// Err is why the source couldn't produce a result. A Group keeps its
	// current backends through errors.
	Err error
	// Expired marks an error past the point where the source stands by
	// its last answer (a DNS answer older than stale_ttl): the Group then
	// treats it as an empty result, which allow_empty decides.
	Expired bool
}

// Source finds a backend group's instances.
type Source interface {
	// Run discovers until ctx is done, passing every result to emit,
	// one at a time. It looks again at once whenever refresh receives,
	// which is how an operator forces a refresh. It must return promptly
	// once ctx is done and leave no goroutine behind.
	Run(ctx context.Context, refresh <-chan struct{}, emit func(Update))
}

// Env is what a source gets besides its config.
type Env struct {
	// Group names the backend group, for logs and metrics.
	Group string
	// Logger is where the source logs. Never nil once NewSource returns.
	Logger *log.Logger
	// Observer is told about lookups and reconnects, for metrics. Never
	// nil once NewSource returns.
	Observer Observer
}

// WithDefaults returns env with a nil Logger or Observer replaced by
// the defaults: the standard logger, and an observer that ignores all.
func (env Env) WithDefaults() Env {
	if env.Logger == nil {
		env.Logger = log.Default()
	}
	if env.Observer == nil {
		env.Observer = nopObserver{}
	}
	return env
}

// Factory builds a source for cfg, whose Type it was registered for.
type Factory func(cfg *config.DiscoveryConfig, env Env) (Source, error)

var (
	registryMu sync.RWMutex
	factories  = map[string]Factory{}
)

// Register makes a discovery type available. Sources register from an
// init function; registering a type twice panics.
func Register(typ string, f Factory) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, dup := factories[typ]; dup {
		panic("discovery: type " + typ + " registered twice")
	}
	factories[typ] = f
}

// Types returns the registered discovery types, sorted.
func Types() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, 0, len(factories))
	for t := range factories {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// ErrNotCompiled is returned for a discovery type this binary was built
// without.
var ErrNotCompiled = errors.New("discovery: type not compiled into this binary")

// NewSource builds the source cfg describes.
func NewSource(cfg *config.DiscoveryConfig, env Env) (Source, error) {
	registryMu.RLock()
	f, ok := factories[cfg.Type]
	registryMu.RUnlock()
	if !ok {
		if cfg.Type == config.DiscoveryKubernetes {
			return nil, fmt.Errorf("%w: kubernetes discovery needs a build with -tags kubernetes", ErrNotCompiled)
		}
		return nil, fmt.Errorf("%w: %q", ErrNotCompiled, cfg.Type)
	}
	return f(cfg, env.WithDefaults())
}

// wait waits for d, a forced refresh, or ctx's end, and reports
// whether ctx is still live.
func wait(ctx context.Context, d time.Duration, refresh <-chan struct{}) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
	case <-refresh:
	}
	return ctx.Err() == nil
}
