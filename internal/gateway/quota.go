package gateway

import (
	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/quota"
)

// buildQuota compiles cfg's quotas into an engine counting in the
// gateway's store; nil when quotas are off. It's rebuilt on every reload,
// but the counters, overrides, and grants all live in the store, so a
// reload that changes a limit applies it to the next request without
// resetting anyone's usage.
func (g *Gateway) buildQuota(cfg *config.Config) (*quota.Engine, error) {
	return quota.New(cfg, g.store, quota.WithMetrics(g.metrics), quota.WithLogger(g.quotaLog))
}

// Quota returns the live quota engine, or nil when quotas are off.
func (g *Gateway) Quota() *quota.Engine { return g.quota.Load() }

// quotaHot feeds gatekeeper_quota_clients_above_threshold.
func (g *Gateway) quotaHot() []metrics.QuotaHot {
	if e := g.quota.Load(); e != nil {
		return e.HotClients()
	}
	return nil
}

// logQuotas says what quotas do, and warns loudly when a store failure
// would let requests through unchecked.
func (g *Gateway) logQuotas(cfg *config.Config) {
	q := cfg.Quotas
	if !q.Enabled {
		return
	}
	g.logger.Printf("quotas: enabled (%d tier(s) account-wide, %d group(s), timezone %s, store %s)",
		len(q.Tiers), len(q.Groups), q.Timezone, cfg.Storage.Backend)
	if q.OnStoreError == config.QuotaFailOpen {
		g.logger.Printf("quotas: WARNING: on_store_error is fail_open: while the quota store can't be reached, requests are let through WITHOUT a quota check")
	}
	if cfg.Storage.Backend == "memory" {
		g.logger.Printf("quotas: counting in memory: each gateway instance counts on its own, and counts are lost on restart; use storage.backend redis to share them")
	}
}
