package quota

import (
	"context"
	"sort"
	"time"

	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
)

// HotThreshold is the share of a limit past which a client counts in
// gatekeeper_quota_clients_above_threshold.
const HotThreshold = 80.0

// Clients past HotThreshold are counted, per window, tier, and scope, in
// counters of their own: the request whose increment crosses it adds one,
// so each client counts once per window, whichever instance served it,
// and the gauge never needs a per-client label or a scan. Only calendar
// periods are counted: a rolling period's usage also goes down, and a
// client can cross the threshold again and again.
const hotPrefix = "quota-hot:"

func hotKey(period, window, scope, tier string) string {
	return hotPrefix + period + ":" + window + ":" + scope + ":" + tier
}

// noteHot counts a client whose usage of c went from before to after,
// if that crossed HotThreshold.
func (e *Engine) noteHot(ctx context.Context, d *Decision, c Check, before, after int64) {
	p := e.policy.periods[c.Period]
	if p.Rolling() || percentUsed(c, before) >= HotThreshold || percentUsed(c, after) < HotThreshold {
		return
	}
	key := hotKey(c.Period, c.window.ID, c.Scope, d.Client.Tier)
	if _, err := e.counters.AddCounters(ctx, []string{key}, 1, []time.Time{c.expireAt}); err != nil {
		e.log.Printf("quota: counting clients past %v%% failed: %v", HotThreshold, err)
	}
}

// hotScrapeTimeout bounds reading the counters for one scrape.
const hotScrapeTimeout = time.Second

// HotClients reports how many clients are past HotThreshold of each
// calendar period of each tier with a quota, in the current windows.
func (e *Engine) HotClients() []metrics.QuotaHot {
	ctx, cancel := context.WithTimeout(context.Background(), hotScrapeTimeout)
	defer cancel()
	now := e.now()
	var out []metrics.QuotaHot
	var keys []string
	for _, name := range e.scopeNames() {
		sc := e.policy.scopes[name]
		tiers := make([]string, 0, len(sc.tiers))
		for t := range sc.tiers {
			tiers = append(tiers, t)
		}
		sort.Strings(tiers)
		for _, tier := range tiers {
			for _, period := range []string{config.QuotaHourly, config.QuotaDaily, config.QuotaMonthly} {
				if _, ok := sc.tiers[tier][period]; !ok {
					continue
				}
				w := e.policy.periods[period].Windows(now)[0]
				keys = append(keys, hotKey(period, w.ID, name, tier))
				out = append(out, metrics.QuotaHot{Tier: tier, Group: name, Period: period})
			}
		}
	}
	values, err := e.counters.LoadCounters(ctx, keys)
	if err != nil {
		return nil
	}
	for i := range out {
		out[i].Clients = values[i]
	}
	return out
}
