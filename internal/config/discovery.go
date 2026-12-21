package config

import "time"

// Service discovery types, for DiscoveryConfig.Type.
const (
	DiscoveryDNS        = "dns"
	DiscoveryFile       = "file"
	DiscoveryConsul     = "consul"
	DiscoveryKubernetes = "kubernetes"
)

// DNS record types, for DNSDiscovery.RecordType.
const (
	DNSRecordA        = "A"
	DNSRecordAAAA     = "AAAA"
	DNSRecordAAndAAAA = "A_AAAA"
	DNSRecordSRV      = "SRV"
)

// DiscoveryConfig makes a backend group (a route's, a traffic split
// variant's, or a mirror's shadows) take its backends from a service
// registry instead of, or on top of, a static list. Discovered instances
// join the group's load balancer exactly like configured backends:
// same strategy, health checks, per-backend circuit breakers, and
// metrics.
type DiscoveryConfig struct {
	// Type is the registry: dns, file, consul, or kubernetes. Exactly
	// the matching block below must be set.
	Type string `yaml:"type"`

	DNS        *DNSDiscovery        `yaml:"dns,omitempty"`
	File       *FileDiscovery       `yaml:"file,omitempty"`
	Consul     *ConsulDiscovery     `yaml:"consul,omitempty"`
	Kubernetes *KubernetesDiscovery `yaml:"kubernetes,omitempty"`

	// Scheme is the URL scheme of discovered backends: http, or https.
	// Defaults to https when the group's backend_tls is enabled, else
	// http.
	Scheme string `yaml:"scheme,omitempty"`

	// RefreshInterval is how often a source checks again when it has no
	// better signal: the polling interval of a file source, the retry
	// interval after a failed lookup or query, and the DNS refresh when
	// an answer carries no TTL. Defaults to 30s.
	RefreshInterval Duration `yaml:"refresh_interval"`

	// FallbackToStatic adds the group's static backends to the last
	// known good set while discovery is failing. Static backends are
	// also the group's backends until the first successful discovery.
	FallbackToStatic bool `yaml:"fallback_to_static"`

	// SlowStart, when set, ramps a newly discovered instance's weight
	// from almost nothing up to its full weight over this long.
	SlowStart Duration `yaml:"slow_start"`

	// MaxInstances caps how many discovered instances the group uses.
	// Defaults to 100.
	MaxInstances int `yaml:"max_instances"`

	// AllowedCIDRs, when set, are the only address ranges a discovered
	// instance may be in. Loopback, link-local (169.254.0.0/16, fe80::/10)
	// and cloud metadata addresses are refused unless a range listed here
	// contains them.
	AllowedCIDRs []string `yaml:"allowed_cidrs"`

	// AllowEmpty lets a successful but empty discovery result empty the
	// group. By default an empty result is refused and the current
	// backends are kept.
	AllowEmpty bool `yaml:"allow_empty"`
}

// DNSDiscovery resolves a name into backends: A and/or AAAA records with
// a fixed port, or SRV records carrying their own targets, ports,
// priorities, and weights.
type DNSDiscovery struct {
	// Name is the name looked up, e.g. "orders.service.internal" or
	// "_http._tcp.orders.service.internal" for SRV.
	Name string `yaml:"name"`

	// RecordType is A (the default), AAAA, A_AAAA (both), or SRV.
	RecordType string `yaml:"record_type,omitempty"`

	// Port is the backends' port for A and AAAA records. SRV records
	// carry their own.
	Port int `yaml:"port,omitempty"`

	// Nameservers are the resolvers asked, as host or host:port (port 53
	// by default), in order. Empty means the system's (/etc/resolv.conf).
	Nameservers []string `yaml:"nameservers,omitempty"`

	// Timeout bounds each query. Defaults to 2s.
	Timeout Duration `yaml:"timeout"`

	// MinTTL and MaxTTL bound how long an answer is used before it's
	// looked up again, whatever TTL it carries. Default 5s and 5m.
	MinTTL Duration `yaml:"min_ttl"`
	MaxTTL Duration `yaml:"max_ttl"`

	// StaleTTL is how long the last good answer keeps being used while
	// lookups fail (NXDOMAIN, SERVFAIL, timeouts) or come back empty.
	// Defaults to 5m.
	StaleTTL Duration `yaml:"stale_ttl"`
}

// FileDiscovery reads backends from a YAML or JSON file, watching it for
// changes.
type FileDiscovery struct {
	// Path is the file, ending in .yaml, .yml, or .json.
	Path string `yaml:"path"`

	// Debounce is how long the file must stay unchanged after a change
	// before it's read, so a write in several steps is read once, whole.
	// Defaults to 250ms.
	Debounce Duration `yaml:"debounce"`
}

// ConsulDiscovery asks Consul's health API for the passing instances of
// a service, with blocking queries so changes arrive within moments.
type ConsulDiscovery struct {
	// Address is Consul's HTTP API, e.g. "http://127.0.0.1:8500".
	// Defaults to http://127.0.0.1:8500.
	Address string `yaml:"address,omitempty"`

	// Service is the service name.
	Service string `yaml:"service"`

	// Datacenter, if set, is queried instead of the agent's own.
	Datacenter string `yaml:"datacenter,omitempty"`

	// Tags, if set, keeps only instances carrying every one of them.
	Tags []string `yaml:"tags,omitempty"`

	// TokenEnv and TokenFile name where the ACL token is read from: an
	// environment variable or a file. At most one may be set. The token
	// itself never goes in the config, and is never logged.
	TokenEnv  string `yaml:"token_env,omitempty"`
	TokenFile string `yaml:"token_file,omitempty"`

	// Token is refused: it exists only so a token written into the config
	// in plain text is an error instead of being silently ignored.
	Token string `yaml:"token,omitempty"`

	// WaitTime is how long a blocking query may wait for a change.
	// Defaults to 5m; Consul caps it at 10m.
	WaitTime Duration `yaml:"wait_time"`

	// TLS configures the connection to Consul.
	TLS BackendTLSConfig `yaml:"tls"`
}

// KubernetesDiscovery watches a Service's EndpointSlices.
type KubernetesDiscovery struct {
	// Namespace is the Service's namespace. Defaults to "default".
	Namespace string `yaml:"namespace,omitempty"`

	// Service is the Service's name.
	Service string `yaml:"service"`

	// PortName is the name of the port in the EndpointSlices to use.
	// Empty uses the slices' only port.
	PortName string `yaml:"port_name,omitempty"`

	// Kubeconfig is a kubeconfig file to use. Empty uses the in-cluster
	// config (the pod's service account).
	Kubeconfig string `yaml:"kubeconfig,omitempty"`
}

// Discovery defaults.
const (
	DefaultDiscoveryRefreshInterval = 30 * time.Second
	DefaultDiscoveryMaxInstances    = 100
	DefaultDNSTimeout               = 2 * time.Second
	DefaultDNSMinTTL                = 5 * time.Second
	DefaultDNSMaxTTL                = 5 * time.Minute
	DefaultDNSStaleTTL              = 5 * time.Minute
	DefaultFileDebounce             = 250 * time.Millisecond
	DefaultConsulAddress            = "http://127.0.0.1:8500"
	DefaultConsulWaitTime           = 5 * time.Minute
	DefaultKubernetesNamespace      = "default"
)

// DiscoveryEnabled reports whether the route's own backend group uses
// service discovery.
func (r Route) DiscoveryEnabled() bool { return r.Discovery != nil }

// EffectiveScheme returns the scheme of discovered backends: Scheme, or
// https when tlsEnabled (the group's backend_tls), else http.
func (d *DiscoveryConfig) EffectiveScheme(tlsEnabled bool) string {
	switch {
	case d.Scheme != "":
		return d.Scheme
	case tlsEnabled:
		return "https"
	default:
		return "http"
	}
}

// applyDiscoveryDefaults fills in every discovery section's defaults: the
// routes', their variants', and their mirrors'.
func (c *Config) applyDiscoveryDefaults() {
	for i := range c.Routes {
		r := &c.Routes[i]
		r.Discovery.applyDefaults()
		if r.TrafficSplit != nil {
			for j := range r.TrafficSplit.Variants {
				r.TrafficSplit.Variants[j].Discovery.applyDefaults()
			}
		}
		if r.Mirror != nil {
			r.Mirror.Discovery.applyDefaults()
		}
	}
}

// applyDefaults fills d's unset fields; a nil d is left alone.
func (d *DiscoveryConfig) applyDefaults() {
	if d == nil {
		return
	}
	if d.RefreshInterval.Duration == 0 {
		d.RefreshInterval.Duration = DefaultDiscoveryRefreshInterval
	}
	if d.MaxInstances == 0 {
		d.MaxInstances = DefaultDiscoveryMaxInstances
	}
	if dns := d.DNS; dns != nil {
		if dns.RecordType == "" {
			dns.RecordType = DNSRecordA
		}
		if dns.Timeout.Duration == 0 {
			dns.Timeout.Duration = DefaultDNSTimeout
		}
		if dns.MinTTL.Duration == 0 {
			dns.MinTTL.Duration = DefaultDNSMinTTL
		}
		if dns.MaxTTL.Duration == 0 {
			dns.MaxTTL.Duration = DefaultDNSMaxTTL
		}
		if dns.StaleTTL.Duration == 0 {
			dns.StaleTTL.Duration = DefaultDNSStaleTTL
		}
	}
	if f := d.File; f != nil && f.Debounce.Duration == 0 {
		f.Debounce.Duration = DefaultFileDebounce
	}
	if cs := d.Consul; cs != nil {
		if cs.Address == "" {
			cs.Address = DefaultConsulAddress
		}
		if cs.WaitTime.Duration == 0 {
			cs.WaitTime.Duration = DefaultConsulWaitTime
		}
	}
	if k := d.Kubernetes; k != nil && k.Namespace == "" {
		k.Namespace = DefaultKubernetesNamespace
	}
}
