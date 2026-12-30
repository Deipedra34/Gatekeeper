package apikeys

import (
	"context"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/ratelimiter/store"
)

// Service is managed keys as the gateway runs them: the store, the
// verifier in front of it, and the background work that keeps the cache
// honest and writes last_used_at back.
type Service struct {
	cfg      config.ManagedKeysConfig
	store    Store
	hasher   *Hasher
	verifier *Verifier
	used     lastUsed
	metrics  *metrics.Metrics // may be nil
	log      *log.Logger
	now      func() time.Time

	ownerMu sync.Mutex // see checkOwnerLimit

	live atomic.Pointer[config.Config] // see UseConfig

	stats atomic.Pointer[metrics.ManagedKeys] // see Stats

	seen   Version // the last version this instance saw
	known  bool    // whether seen came from the store
	cancel context.CancelFunc
	done   chan struct{}
}

// Open builds the key store cfg names, keeping keys in st with backend
// store.
func Open(cfg config.ManagedKeysConfig, st store.Store) (Store, error) {
	if cfg.Backend == config.ManagedKeysFile {
		return NewFileStore(cfg.File)
	}
	return NewKVStore(st), nil
}

// NewService loads the pepper and starts managed keys on ks. Close stops
// it.
func NewService(cfg config.ManagedKeysConfig, ks Store, m *metrics.Metrics, logger *log.Logger) (*Service, error) {
	return newService(cfg, ks, m, logger, time.Now)
}

func newService(cfg config.ManagedKeysConfig, ks Store, m *metrics.Metrics, logger *log.Logger, now func() time.Time) (*Service, error) {
	pepper, err := LoadPepper(&cfg)
	if err != nil {
		return nil, err
	}
	h, err := NewHasher(pepper)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{
		cfg: cfg, store: ks, hasher: h, verifier: NewVerifier(cfg, ks, h), metrics: m, log: logger, now: now,
		cancel: cancel, done: make(chan struct{}),
	}
	s.verifier.now = now
	// Where this instance starts from. If the store is down, the first
	// poll that reaches it counts as a change, which only purges an
	// empty cache.
	first, stop := context.WithTimeout(ctx, lookupTimeout)
	defer stop()
	if s.seen, err = ks.Version(first); err != nil {
		logger.Printf("apikeys: WARNING: key store unavailable at start (%v); managed keys are refused until it answers", err)
	}
	s.known = err == nil
	go s.run(ctx)
	return s, nil
}

// Config returns the settings the service was built from.
func (s *Service) Config() config.ManagedKeysConfig { return s.cfg }

// Verify checks req's key and notes when it was used.
func (s *Service) Verify(ctx context.Context, req Request) Result {
	r := s.verifier.Verify(ctx, req)
	if s.metrics != nil {
		if r.OK() {
			s.metrics.ManagedKeyAuthSuccesses.Inc()
		} else {
			s.metrics.ManagedKeyAuthFailures.WithLabelValues(string(r.Reason)).Inc()
		}
	}
	if r.OK() {
		s.used.mark(r.Key.ID, s.now())
	}
	return r
}

// flushTimeout bounds one write of last_used_at.
const flushTimeout = 5 * time.Second

func (s *Service) run(ctx context.Context) {
	defer close(s.done)
	poll := time.NewTicker(s.cfg.PollInterval.Duration)
	defer poll.Stop()
	flush := time.NewTicker(s.cfg.LastUsedFlushInterval.Duration)
	defer flush.Stop()
	count := time.NewTicker(statsInterval)
	defer count.Stop()
	s.countKeys(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			s.poll(ctx)
		case <-count.C:
			s.countKeys(ctx)
		case <-flush.C:
			s.flush()
		}
	}
}

func (s *Service) flush() {
	ctx, cancel := context.WithTimeout(context.Background(), flushTimeout)
	defer cancel()
	if err := s.used.flush(ctx, s.store); err != nil {
		s.log.Printf("apikeys: writing last_used_at failed, trying again later: %v", err)
	}
}

// poll asks the store for its version and, when that moved, drops
// everything cached. Any instance's change moves it, so a key revoked
// anywhere stops working here within poll_interval plus one round trip.
func (s *Service) poll(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	v, err := s.store.Version(ctx)
	if down := err != nil; s.verifier.down.Swap(down) != down && ctx.Err() != context.Canceled {
		if down {
			s.log.Printf("apikeys: WARNING: key store unavailable (%v); cached keys keep working for %s, others are refused", err, s.cfg.StaleGrace.Duration)
		} else {
			s.log.Printf("apikeys: key store is back")
		}
	}
	if err != nil {
		return
	}
	if v.N == s.seen.N && v.At.Equal(s.seen.At) {
		s.known = true
		return
	}
	s.verifier.Purge()
	// Without a version to compare with, the change may be from before
	// this instance started. Clocks that disagree can't make it negative.
	if s.metrics != nil && s.known {
		s.metrics.ManagedKeyPropagation.Observe(max(0, s.now().Sub(v.At).Seconds()))
	}
	s.seen, s.known = v, true
	s.countKeys(ctx)
}

// Close stops the background work and writes last_used_at one last time.
func (s *Service) Close() {
	s.cancel()
	<-s.done
	s.flush()
}

// String names the backend for logs.
func (s *Service) String() string {
	if s.cfg.Backend == config.ManagedKeysFile {
		return "file " + s.cfg.File
	}
	return fmt.Sprintf("the gateway's store (cache %s, revocations seen within %s)", s.cfg.CacheTTL.Duration, s.cfg.PollInterval.Duration)
}
