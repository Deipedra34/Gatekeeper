package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadManaged(t *testing.T, managed string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "c.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
auth: {enabled: true}
routes: [{path_prefix: /a, target: "http://127.0.0.1:1"}]
`+managed), 0o600))
	return Load(path)
}

func TestManagedKeys_Defaults(t *testing.T) {
	cfg, err := loadManaged(t, `api_keys: {managed: {enabled: true, pepper_env: P}}`)
	require.NoError(t, err)
	m := cfg.APIKeys.Managed
	assert.True(t, cfg.ManagedKeysEnabled())
	assert.Equal(t, ManagedKeysStore, m.Backend)
	assert.Equal(t, "gk_live", m.Prefix)
	assert.Equal(t, time.Second, m.PollInterval.Duration)
	assert.Zero(t, m.MaxKeysPerOwner)

	_, err = loadManaged(t, "")
	assert.ErrorContains(t, err, "auth.api_keys is empty", "still required without managed keys")
}

func TestManagedKeys_Validation(t *testing.T) {
	for setting, want := range map[string]string{
		`pepper_file: p`:                  "exactly one of pepper_env and pepper_file",
		`backend: file`:                   "file is required",
		`backend: sqlite`:                 "must be store or file",
		`prefix: GK-Live`:                 "prefix",
		`poll_interval: 6s`:               "at most 5s",
		`cache_ttl: -1s`:                  "cache_ttl must be > 0",
		`cache_size: -1`:                  "cache_size",
		`max_keys_per_owner: -1`:          "can't be negative",
		`route_groups: {readers: ["/z"]}`: `no route "/z"`,
	} {
		_, err := loadManaged(t, "api_keys: {managed: {enabled: true, pepper_env: P, "+setting+"}}")
		assert.ErrorContains(t, err, want, setting)
	}
}

func TestValidQuotaClient_Owner(t *testing.T) {
	assert.True(t, ValidQuotaClient("owner:acme"))
	assert.False(t, ValidQuotaClient("owner:"))
}
