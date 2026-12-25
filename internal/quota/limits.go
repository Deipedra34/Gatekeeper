package quota

import (
	"slices"
	"time"

	"gatekeeper/internal/config"
)

// policy is the quotas section compiled: which quotas cover each route,
// and each tier's and overridden client's limits in them.
type policy struct {
	periods map[string]Period
	scopes  map[string]*scope
	// byRoute are the scopes covering each route, account-wide first. A
	// route missing from it has no quota at all.
	byRoute map[string][]*scope
}

// scope is one set of counters: the account-wide quota or a group's.
type scope struct {
	name  string
	tiers map[string]config.QuotaLimits
	// overrides are quotas.overrides' limits for this scope, by client.
	overrides map[string]config.QuotaLimits
}

func newPolicy(cfg config.QuotaConfig, routes []config.Route, loc *time.Location) (*policy, error) {
	p := &policy{periods: map[string]Period{}, scopes: map[string]*scope{}, byRoute: map[string][]*scope{}}
	for _, name := range config.QuotaPeriods {
		period, err := NewPeriod(name, loc)
		if err != nil {
			return nil, err
		}
		p.periods[name] = period
	}

	if len(cfg.Tiers) > 0 {
		account := &scope{name: AccountScope, tiers: cfg.Tiers, overrides: map[string]config.QuotaLimits{}}
		p.scopes[AccountScope] = account
		for _, rt := range routes {
			if label := rt.Label(); len(cfg.Routes) == 0 || slices.Contains(cfg.Routes, label) {
				p.byRoute[label] = append(p.byRoute[label], account)
			}
		}
	}
	for _, g := range cfg.Groups {
		sc := &scope{name: g.Name, tiers: g.Tiers, overrides: map[string]config.QuotaLimits{}}
		p.scopes[g.Name] = sc
		for _, label := range g.Routes {
			p.byRoute[label] = append(p.byRoute[label], sc)
		}
	}
	for _, o := range cfg.Overrides {
		name := o.Group
		if name == "" {
			name = AccountScope
		}
		if sc, ok := p.scopes[name]; ok {
			sc.overrides[OverrideClient(o)] = o.Limits
		}
	}
	return p, nil
}

// limitsFor returns client's limits in sc, by period: its tier's, with
// a quotas.overrides entry for it laid over them. nil means no quota.
func (sc *scope) limitsFor(client Client) map[string]int64 {
	base := sc.tiers[client.Tier]
	over := sc.overrides[client.ID]
	if len(base) == 0 && len(over) == 0 {
		return nil
	}
	out := make(map[string]int64, len(base)+len(over))
	for period, n := range base {
		out[period] = n
	}
	for period, n := range over {
		out[period] = n
	}
	return out
}
