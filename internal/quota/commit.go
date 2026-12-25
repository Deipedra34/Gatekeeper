package quota

import (
	"context"
	"strconv"
	"time"
)

// Commit counts d's request against every quota that covered it: Cost
// added to each period's current window, in one atomic step. A request
// with a cost of 0 touches nothing.
//
// Check and Commit are separate so a request is only counted once it has
// actually been forwarded; the price is that concurrent requests of one
// client, each checked before any of them is counted, can together go
// past a limit by as many requests as were in flight at once. The
// counters themselves are always exact.
func (e *Engine) Commit(ctx context.Context, d *Decision) error {
	if d == nil || d.Cost == 0 || len(d.Checks) == 0 {
		return nil
	}
	keys := make([]string, len(d.Checks))
	expireAt := make([]time.Time, len(d.Checks))
	for i, c := range d.Checks {
		keys[i], expireAt[i] = c.key, c.expireAt
	}
	after, err := e.counters.AddCounters(ctx, keys, d.Cost, expireAt)
	if err != nil {
		return err
	}
	e.committed(ctx, d, after)
	return nil
}

// committed is told the counters' values after d's request was counted.
// A quota the request used up is logged, once, by the instance whose
// request did it: usage before the request is worked out from the new
// value, not from what Check read, so of several concurrent requests
// only the one whose increment crossed the limit logs it.
func (e *Engine) committed(ctx context.Context, d *Decision, after []int64) {
	if e.metrics != nil {
		e.metrics.QuotaConsumed.WithLabelValues(d.Client.Tier, d.Route).Add(float64(d.Cost))
	}
	for i, c := range d.Checks {
		if i >= len(after) {
			return
		}
		// Usage in other windows of a rolling period counts too.
		now := c.Used - c.counts[len(c.counts)-1] + after[i]
		before := now - d.Cost
		if e.metrics != nil {
			for _, t := range e.crossed(c, before, now) {
				e.metrics.QuotaSoftLimitWarnings.WithLabelValues(d.Client.Tier, d.Route, c.Period,
					strconv.FormatFloat(t, 'f', -1, 64)).Inc()
			}
		}
		e.noteHot(ctx, d, c, before, now)
		if before < c.Limit && now >= c.Limit {
			e.log.Printf("quota: client %s (tier %s) has used its %s quota%s of %d; it resets %s",
				d.Client.ID, d.Client.Tier, c.Period, scopeSuffix(c.Scope), c.Limit, c.Reset.UTC().Format(time.RFC3339))
		}
	}
}

func scopeSuffix(scope string) string {
	if scope == AccountScope {
		return ""
	}
	return " for group " + scope
}
