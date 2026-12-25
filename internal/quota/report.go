package quota

import (
	"context"
	"slices"
	"sort"
	"time"

	"gatekeeper/internal/config"
)

// PeriodUsage is one quota period's state for one client.
type PeriodUsage struct {
	// Group is the group's name, "" for the account-wide quota.
	Group  string `json:"group,omitempty"`
	Period string `json:"period"`
	// Routes are the routes the quota covers.
	Routes []string `json:"routes"`
	// Limit is the client's limit, grants included, and Remaining
	// what's left of it.
	Limit     int64     `json:"limit"`
	Used      int64     `json:"used"`
	Remaining int64     `json:"remaining"`
	Reset     time.Time `json:"reset"`
	// WindowStart is when the current window started: for a rolling
	// period, the oldest bucket counted.
	WindowStart time.Time `json:"window_start"`
}

// ClientUsage is everything quotas know about one client.
type ClientUsage struct {
	Client  string        `json:"client"`
	Tier    string        `json:"tier"`
	Periods []PeriodUsage `json:"periods"`
	// Overrides are the limits the admin API set, by group ("" for the
	// account-wide quota); config overrides are in Periods' limits.
	Overrides map[string]config.QuotaLimits `json:"overrides,omitempty"`
	Grants    []Grant                       `json:"grants,omitempty"`
}

// Usage reports client's usage of every quota it has, now: the periods
// its tier, a config override, or an admin override give it a limit in.
func (e *Engine) Usage(ctx context.Context, client Client) (ClientUsage, error) {
	now := e.now()
	admin, _, err := e.loadAdmin(ctx, client.ID)
	if err != nil {
		return ClientUsage{}, err
	}
	admin.dropExpired(now)
	out := ClientUsage{Client: client.ID, Tier: client.Tier, Periods: []PeriodUsage{}, Grants: admin.Grants}
	for scope, limits := range admin.Overrides {
		if out.Overrides == nil {
			out.Overrides = map[string]config.QuotaLimits{}
		}
		out.Overrides[groupName(scope)] = limits
	}

	var keys []string
	type item struct {
		usage  PeriodUsage
		period Period
		counts int
	}
	var items []item
	for _, name := range e.scopeNames() {
		sc := e.policy.scopes[name]
		limits := sc.limitsFor(client)
		if limits == nil {
			limits = map[string]int64{}
		}
		admin.apply(name, limits, now)
		for _, period := range config.QuotaPeriods {
			limit, ok := limits[period]
			if !ok {
				continue
			}
			p := e.policy.periods[period]
			windows := p.Windows(now)
			for _, w := range windows {
				keys = append(keys, counterKey(period, w.ID, name, client.ID))
			}
			items = append(items, item{
				usage: PeriodUsage{
					Group: groupName(name), Period: period, Routes: e.routesOf(name),
					Limit: limit, WindowStart: windows[0].Start.UTC(),
				},
				period: p, counts: len(windows),
			})
		}
	}
	values, err := e.counters.LoadCounters(ctx, keys)
	if err != nil {
		return ClientUsage{}, err
	}
	i := 0
	for _, it := range items {
		counts := values[i : i+it.counts]
		i += it.counts
		u := it.usage
		for _, n := range counts {
			u.Used += n
		}
		u.Remaining = max(0, u.Limit-u.Used)
		u.Reset = it.period.Reset(now, counts, u.Limit, 1).UTC()
		out.Periods = append(out.Periods, u)
	}
	return out, nil
}

// scopeNames are the quotas' scopes, account-wide first, then groups by
// name.
func (e *Engine) scopeNames() []string {
	var out []string
	for name := range e.policy.scopes {
		if name != AccountScope {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	if _, ok := e.policy.scopes[AccountScope]; ok {
		out = append([]string{AccountScope}, out...)
	}
	return out
}

// routesOf are the routes scope covers, sorted.
func (e *Engine) routesOf(scope string) []string {
	var out []string
	for route, scopes := range e.policy.byRoute {
		for _, sc := range scopes {
			if sc.name == scope {
				out = append(out, route)
			}
		}
	}
	slices.Sort(out)
	return out
}

// ScopeFor maps a group's name to its scope: "" is the account-wide
// quota. ok is false when there's no such quota.
func (e *Engine) ScopeFor(group string) (string, bool) {
	scope := group
	if scope == "" {
		scope = AccountScope
	}
	_, ok := e.policy.scopes[scope]
	return scope, ok
}

// Reset clears client's usage in the current windows of period in scope,
// or of every period and scope it leaves empty, and returns how many
// counters it cleared. A rolling period's every bucket is cleared, so its
// usage starts over from zero. Earlier windows, kept for the usage export
// by quotas.retention, are left alone.
func (e *Engine) Reset(ctx context.Context, client, scope, period string) (int, error) {
	now := e.now()
	n := 0
	for _, name := range e.scopeNames() {
		if scope != "" && name != scope {
			continue
		}
		for _, pname := range config.QuotaPeriods {
			if period != "" && pname != period {
				continue
			}
			for _, w := range e.policy.periods[pname].Windows(now) {
				if err := e.st.Delete(ctx, counterKey(pname, w.ID, name, client)); err != nil {
					return n, err
				}
				n++
			}
		}
	}
	return n, nil
}
