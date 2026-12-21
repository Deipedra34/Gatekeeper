package gateway

import (
	"fmt"
	"time"

	"gatekeeper/internal/config"
	"gatekeeper/internal/discovery"
	"gatekeeper/internal/metrics"
)

// discoveryMetrics reports what the discovery groups do to /metrics.
type discoveryMetrics struct{ m *metrics.Metrics }

var _ discovery.Observer = discoveryMetrics{}

func (d discoveryMetrics) Refreshed(group, source string, ok bool, at time.Time) {
	result := "failure"
	if ok {
		result = "success"
		d.m.DiscoveryLastSuccess.WithLabelValues(group, source).Set(float64(at.UnixNano()) / 1e9)
	}
	d.m.DiscoveryRefreshes.WithLabelValues(group, source, result).Inc()
}

func (d discoveryMetrics) Changed(group, source string, instances, added, removed int) {
	d.m.DiscoveryInstances.WithLabelValues(group, source).Set(float64(instances))
	d.m.DiscoveryChanges.WithLabelValues(group, source, "added").Add(float64(added))
	d.m.DiscoveryChanges.WithLabelValues(group, source, "removed").Add(float64(removed))
}

func (d discoveryMetrics) EmptyRejected(group, source string) {
	d.m.DiscoveryEmptyRejected.WithLabelValues(group, source).Inc()
}

func (d discoveryMetrics) AddressRejected(group, source, reason string) {
	d.m.DiscoveryRejectedAddresses.WithLabelValues(group, source, reason).Inc()
}

func (d discoveryMetrics) DNSLookup(group, recordType string, took time.Duration) {
	d.m.DiscoveryDNSLookupDuration.WithLabelValues(group, recordType).Observe(took.Seconds())
}

func (d discoveryMetrics) Reconnected(group, source string) {
	d.m.DiscoveryReconnects.WithLabelValues(group, source).Inc()
}

func (d discoveryMetrics) Stopped(group, source string) {
	d.m.DiscoveryInstances.DeleteLabelValues(group, source)
	d.m.DiscoveryLastSuccess.DeleteLabelValues(group, source)
}

// logDiscovery logs, for each backend group that takes its backends from
// service discovery, where it looks. It names no credentials: a Consul
// token is only ever read from its env var or file, which are named.
func (g *Gateway) logDiscovery(cfg *config.Config) {
	for _, rt := range cfg.Routes {
		if rt.Discovery != nil {
			g.logger.Printf("discovery: route %s takes its backends from %s", rt.Label(), discoveryTarget(*rt.Discovery))
		}
		if ts := rt.TrafficSplit; ts != nil {
			for _, v := range ts.Variants {
				if v.Discovery != nil {
					g.logger.Printf("discovery: route %s variant %s takes its backends from %s", rt.Label(), v.Name, discoveryTarget(*v.Discovery))
				}
			}
		}
		if rt.MirrorEnabled() && rt.Mirror.Discovery != nil {
			g.logger.Printf("discovery: route %s mirrors to shadow backends from %s", rt.Label(), discoveryTarget(*rt.Mirror.Discovery))
		}
	}
}

// discoveryTarget describes where d looks, for the log.
func discoveryTarget(d config.DiscoveryConfig) string {
	var where string
	switch d.Type {
	case config.DiscoveryDNS:
		where = fmt.Sprintf("dns %s %s", d.DNS.RecordType, d.DNS.Name)
	case config.DiscoveryFile:
		where = fmt.Sprintf("file %s", d.File.Path)
	case config.DiscoveryConsul:
		where = fmt.Sprintf("consul service %s at %s", d.Consul.Service, redactedTarget(d.Consul.Address))
		if d.Consul.Datacenter != "" {
			where += " (dc " + d.Consul.Datacenter + ")"
		}
	case config.DiscoveryKubernetes:
		where = fmt.Sprintf("kubernetes service %s/%s", d.Kubernetes.Namespace, d.Kubernetes.Service)
	default:
		where = d.Type
	}
	fallback := "off"
	if d.FallbackToStatic {
		fallback = "on"
	}
	return fmt.Sprintf("%s (max_instances=%d allow_empty=%t fallback_to_static=%s)", where, d.MaxInstances, d.AllowEmpty, fallback)
}
