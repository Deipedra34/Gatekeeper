package config

import (
	"fmt"
	"regexp"
	"time"
)

// Where managed API keys are kept, for ManagedKeysConfig.Backend.
const (
	// ManagedKeysStore keeps them in the gateway's store (storage.backend):
	// Redis, shared by every instance, or memory.
	ManagedKeysStore = "store"
	// ManagedKeysFile keeps them in a JSON file, for a single instance
	// without Redis.
	ManagedKeysFile = "file"
)

// Managed key defaults.
const (
	DefaultManagedKeyPrefix       = "gk_live"
	DefaultManagedKeyCacheTTL     = 30 * time.Second
	DefaultManagedKeyCacheSize    = 10000
	DefaultManagedKeyNegativeTTL  = 30 * time.Second
	DefaultManagedKeyPollInterval = time.Second
	DefaultManagedKeyStaleGrace   = 5 * time.Minute
	DefaultManagedKeyRotation     = 24 * time.Hour
	DefaultManagedKeyLastUsed     = 30 * time.Second
	DefaultManagedKeyFailures     = 30
	DefaultManagedKeyFailWindow   = time.Minute
)

// APIKeysConfig holds the API key settings beyond auth.api_keys.
type APIKeysConfig struct {
	// Managed keeps API keys in a store, created and revoked through the
	// admin API, alongside the keys listed in auth.api_keys. Nil (left
	// out) means only those.
	Managed *ManagedKeysConfig `yaml:"managed,omitempty"`
}

// ManagedKeysConfig configures managed API keys: keys of the form
// <prefix>_<id>_<secret> whose secret is stored only as a peppered hash.
type ManagedKeysConfig struct {
	Enabled bool `yaml:"enabled"`

	// Backend is store (the default) or file.
	Backend string `yaml:"backend"`
	// File is the JSON file keys are kept in with backend file.
	File string `yaml:"file"`

	// Prefix starts every key, e.g. gk_live or gk_test: lower-case
	// letters and digits in parts joined by '_'.
	Prefix string `yaml:"prefix"`

	// PepperEnv names an environment variable, and PepperFile a file,
	// holding the server-side secret key secrets are hashed with. Set
	// exactly one. The pepper must be at least 32 bytes; changing it
	// invalidates every managed key.
	PepperEnv  string `yaml:"pepper_env"`
	PepperFile string `yaml:"pepper_file"`

	// CacheTTL is how long a verified key is trusted without asking the
	// store again, and CacheSize how many are kept (least recently used
	// go first). NegativeCacheTTL is how long an unknown key ID is
	// remembered as unknown.
	CacheTTL         Duration `yaml:"cache_ttl"`
	CacheSize        int      `yaml:"cache_size"`
	NegativeCacheTTL Duration `yaml:"negative_cache_ttl"`

	// PollInterval is how often each instance checks the store for
	// changed keys (a revocation, say) and drops what it cached: a
	// revoked key stops working within this plus one store round trip.
	PollInterval Duration `yaml:"poll_interval"`

	// StaleGrace is how long, while the store can't be reached, keys
	// verified before the outage keep working. Keys not in the cache are
	// refused.
	StaleGrace Duration `yaml:"stale_grace"`

	// RotationGrace is how long a rotated key's old secret keeps working,
	// unless the rotate request says otherwise.
	RotationGrace Duration `yaml:"rotation_grace"`

	// MaxKeysPerOwner caps an owner's keys that aren't revoked or
	// expired; 0 means no cap.
	MaxKeysPerOwner int `yaml:"max_keys_per_owner"`

	// ExpiryWarning, when set, adds X-Key-Expires-Soon to responses for a
	// key that expires within it.
	ExpiryWarning Duration `yaml:"expiry_warning"`

	// LastUsedFlushInterval is how often last_used_at is written back,
	// batched, so verifying a key never writes to the store.
	LastUsedFlushInterval Duration `yaml:"last_used_flush_interval"`

	// MaxFailedLookups failed key checks from one address within
	// FailedLookupWindow make further keys from it refused with 429 until
	// the window passes.
	MaxFailedLookups   int      `yaml:"max_failed_lookups"`
	FailedLookupWindow Duration `yaml:"failed_lookup_window"`

	// RouteGroups name sets of routes (by label) a key's scopes can
	// allow together.
	RouteGroups map[string][]string `yaml:"route_groups"`
}

// ManagedKeysEnabled reports whether managed keys are on.
func (c *Config) ManagedKeysEnabled() bool {
	return c.APIKeys.Managed != nil && c.APIKeys.Managed.Enabled
}

func (m *ManagedKeysConfig) applyDefaults() {
	if m == nil {
		return
	}
	if m.Backend == "" {
		m.Backend = ManagedKeysStore
	}
	if m.Prefix == "" {
		m.Prefix = DefaultManagedKeyPrefix
	}
	defaultDuration(&m.CacheTTL, DefaultManagedKeyCacheTTL)
	defaultDuration(&m.NegativeCacheTTL, DefaultManagedKeyNegativeTTL)
	defaultDuration(&m.PollInterval, DefaultManagedKeyPollInterval)
	defaultDuration(&m.StaleGrace, DefaultManagedKeyStaleGrace)
	defaultDuration(&m.RotationGrace, DefaultManagedKeyRotation)
	defaultDuration(&m.LastUsedFlushInterval, DefaultManagedKeyLastUsed)
	defaultDuration(&m.FailedLookupWindow, DefaultManagedKeyFailWindow)
	if m.CacheSize == 0 {
		m.CacheSize = DefaultManagedKeyCacheSize
	}
	if m.MaxFailedLookups == 0 {
		m.MaxFailedLookups = DefaultManagedKeyFailures
	}
}

func defaultDuration(d *Duration, def time.Duration) {
	if d.Duration == 0 {
		d.Duration = def
	}
}

var managedKeyPrefix = regexp.MustCompile(`^[a-z0-9]+(_[a-z0-9]+)*$`)

// validateManagedKeys checks api_keys.managed.
func (c *Config) validateManagedKeys() error {
	m := c.APIKeys.Managed
	if m == nil || !m.Enabled {
		return nil
	}
	switch m.Backend {
	case ManagedKeysStore:
	case ManagedKeysFile:
		if m.File == "" {
			return fmt.Errorf("api_keys.managed.file is required with backend file")
		}
	default:
		return fmt.Errorf("api_keys.managed.backend must be store or file, got %q", m.Backend)
	}
	if !managedKeyPrefix.MatchString(m.Prefix) || len(m.Prefix) > 32 {
		return fmt.Errorf("api_keys.managed.prefix: lower-case letters and digits in parts joined by '_', at most 32 characters, got %q", m.Prefix)
	}
	if (m.PepperEnv == "") == (m.PepperFile == "") {
		return fmt.Errorf("api_keys.managed: set exactly one of pepper_env and pepper_file")
	}
	for name, d := range map[string]Duration{
		"cache_ttl": m.CacheTTL, "negative_cache_ttl": m.NegativeCacheTTL, "poll_interval": m.PollInterval,
		"stale_grace": m.StaleGrace, "rotation_grace": m.RotationGrace,
		"last_used_flush_interval": m.LastUsedFlushInterval, "failed_lookup_window": m.FailedLookupWindow,
	} {
		if d.Duration <= 0 {
			return fmt.Errorf("api_keys.managed.%s must be > 0", name)
		}
	}
	if m.PollInterval.Duration > 5*time.Second {
		return fmt.Errorf("api_keys.managed.poll_interval must be at most 5s, so a revoked key stops working within seconds")
	}
	if m.CacheSize < 1 || m.CacheSize > 1_000_000 {
		return fmt.Errorf("api_keys.managed.cache_size must be between 1 and 1000000")
	}
	if m.MaxKeysPerOwner < 0 || m.MaxFailedLookups < 0 || m.ExpiryWarning.Duration < 0 {
		return fmt.Errorf("api_keys.managed: max_keys_per_owner, max_failed_lookups, and expiry_warning can't be negative")
	}
	labels := map[string]bool{}
	for _, rt := range c.Routes {
		labels[rt.Label()] = true
	}
	for name, routes := range m.RouteGroups {
		if !quotaGroupName.MatchString(name) {
			return fmt.Errorf("api_keys.managed.route_groups: bad group name %q", name)
		}
		for _, r := range routes {
			if !labels[r] {
				return fmt.Errorf("api_keys.managed.route_groups.%s: no route %q", name, r)
			}
		}
	}
	return nil
}
