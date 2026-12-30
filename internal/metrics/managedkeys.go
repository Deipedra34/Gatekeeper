package metrics

import (
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
)

// ManagedKeys are the managed API key counts, for /metrics.
type ManagedKeys struct {
	ActiveByTier map[string]int
	// ExpiringSoon are active keys that expire within expiry_warning, or
	// seven days without it.
	ExpiringSoon int
}

// managedKeysCollector reports the managed key counts at scrape time.
type managedKeysCollector struct {
	active, expiring *prometheus.Desc
	source           atomic.Pointer[func() (ManagedKeys, bool)]
}

func newManagedKeysCollector() *managedKeysCollector {
	return &managedKeysCollector{
		active: prometheus.NewDesc("gatekeeper_managed_keys_active",
			"Number of active managed API keys, by tier.", []string{"tier"}, nil),
		expiring: prometheus.NewDesc("gatekeeper_managed_keys_expiring_soon",
			"Number of active managed API keys that expire within api_keys.managed.expiry_warning (7 days when unset).", nil, nil),
	}
}

func (c *managedKeysCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.active
	ch <- c.expiring
}

func (c *managedKeysCollector) Collect(ch chan<- prometheus.Metric) {
	src := c.source.Load()
	if src == nil {
		return
	}
	st, ok := (*src)()
	if !ok {
		return
	}
	for tier, n := range st.ActiveByTier {
		ch <- prometheus.MustNewConstMetric(c.active, prometheus.GaugeValue, float64(n), tier)
	}
	ch <- prometheus.MustNewConstMetric(c.expiring, prometheus.GaugeValue, float64(st.ExpiringSoon))
}

// SetManagedKeysSource tells /metrics where to read the managed key
// counts; ok is false while there are none to report.
func (m *Metrics) SetManagedKeysSource(src func() (st ManagedKeys, ok bool)) {
	m.managedKeys.source.Store(&src)
}
