package discovery

import (
	"context"
	"time"

	"gatekeeper/internal/config"
)

// dnsSource discovers a group's instances in DNS.
type dnsSource struct {
	cfg      config.DNSDiscovery
	retry    time.Duration // refresh_interval: how soon to retry a failure
	resolver srvResolver
	now      func() time.Time
	env      Env

	// failingSince is when lookups started failing (zero while they
	// succeed); answered is whether any lookup has succeeded yet.
	failingSince time.Time
	answered     bool
}

// boundTTL is how long an answer with the given TTL is used before it's
// looked up again: the TTL, raised to minTTL and capped at maxTTL, so a
// zero TTL doesn't turn into a lookup storm and a day-long one doesn't
// hide changes for a day.
func boundTTL(ttl, minTTL, maxTTL time.Duration) time.Duration {
	return min(max(ttl, minTTL), maxTTL)
}

// lookup resolves the source's name once, returning the instances and
// how long to use them (the bounded TTL).
func (s *dnsSource) lookup(ctx context.Context) ([]Instance, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout.Duration*time.Duration(max(len(s.cfg.Nameservers), 1))*2)
	defer cancel()
	var (
		insts []Instance
		ttl   time.Duration
		err   error
	)
	start := time.Now()
	defer func() { s.env.Observer.DNSLookup(s.env.Group, s.cfg.RecordType, time.Since(start)) }()
	if s.cfg.RecordType == config.DNSRecordSRV {
		insts, ttl, err = resolveSRV(ctx, s.resolver, s.cfg.Name)
	} else {
		insts, ttl, err = resolveIPs(ctx, s.resolver, s.cfg.Name, s.cfg.RecordType, s.cfg.Port)
	}
	if err != nil {
		return nil, 0, err
	}
	return insts, boundTTL(ttl, s.cfg.MinTTL.Duration, s.cfg.MaxTTL.Duration), nil
}

// result turns one lookup's outcome into the Update to emit. A failed
// lookup (NXDOMAIN, SERVFAIL, a timeout, or an answer without records)
// leaves the group on its last good answer for stale_ttl, counted from
// the first failure; after that the failure is reported as expired, and
// the group treats it as an empty result, which only allow_empty lets
// through.
func (s *dnsSource) result(insts []Instance, err error) Update {
	now := s.now()
	if err == nil {
		s.failingSince, s.answered = time.Time{}, true
		return Update{Instances: insts}
	}
	if s.failingSince.IsZero() {
		s.failingSince = now
	}
	expired := s.answered && now.Sub(s.failingSince) > s.cfg.StaleTTL.Duration
	return Update{Err: err, Expired: expired}
}

func init() { Register(config.DiscoveryDNS, newDNSSource) }

// newDNSSource builds the DNS source cfg describes.
func newDNSSource(cfg *config.DiscoveryConfig, env Env) (Source, error) {
	client, err := newDNSClient(cfg.DNS)
	if err != nil {
		return nil, err
	}
	return &dnsSource{cfg: *cfg.DNS, retry: cfg.RefreshInterval.Duration, resolver: client, now: time.Now, env: env.WithDefaults()}, nil
}

// Run looks the name up in the background: again when the answer's
// bounded TTL runs out, or refresh_interval after a failure. Requests
// never wait on it: they use whatever the last lookup found.
func (s *dnsSource) Run(ctx context.Context, refresh <-chan struct{}, emit func(Update)) {
	for {
		insts, ttl, err := s.lookup(ctx)
		if ctx.Err() != nil {
			return
		}
		emit(s.result(insts, err))
		next := ttl
		if err != nil {
			next = s.retry
		}
		if !wait(ctx, next, refresh) {
			return
		}
	}
}
