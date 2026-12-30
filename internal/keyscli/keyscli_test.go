package keyscli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/admin"
	"gatekeeper/internal/apikeys"
	"gatekeeper/internal/config"
	"gatekeeper/internal/gateway"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/ratelimiter/store"
)

const (
	token  = "cli-test-admin-token"
	legacy = "legacy-config-key"
)

// setup writes a config with file-backed keys and returns its path.
func setup(t *testing.T) string {
	t.Helper()
	t.Setenv("CLI_TEST_PEPPER", strings.Repeat("test-pepper-", 4))
	t.Setenv(AdminTokenEnv, token)
	dir := t.TempDir()
	sum := sha256.Sum256([]byte(token))
	path := filepath.Join(dir, "c.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
auth: {enabled: true, api_keys: [`+legacy+`]}
rate_limit:
  scope: api_key
  tiers: {default: {requests_per_second: 9, burst: 9}, premium: {requests_per_second: 9, burst: 9}}
  clients: {`+legacy+`: premium}
routes: [{path_prefix: /a, target: "http://127.0.0.1:1"}]
admin: {enabled: true, listen: "127.0.0.1:0", tokens: [{id: ops, sha256: "`+hex.EncodeToString(sum[:])+`"}]}
api_keys: {managed: {enabled: true, backend: file, file: "`+filepath.Join(dir, "keys.json")+`", pepper_env: CLI_TEST_PEPPER}}
`), 0o600))
	return path
}

// serve runs the admin API for the config at path.
func serve(t *testing.T, path string) (url string, gw *gateway.Gateway) {
	t.Helper()
	cfg, err := config.Load(path)
	require.NoError(t, err)
	st := store.NewMemoryStore()
	t.Cleanup(func() { st.Close() })
	quiet := log.New(io.Discard, "", 0)
	gw, err = gateway.New(cfg, path, st, metrics.New(), quiet)
	require.NoError(t, err)
	t.Cleanup(gw.Close)
	a, err := admin.New(admin.Options{Config: cfg.Admin, Gateway: gw, Logger: quiet})
	require.NoError(t, err)
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	return srv.URL, gw
}

func run(args ...string) (code int, out, errOut string) {
	var o, e bytes.Buffer
	code = Run(args, &o, &e)
	return code, o.String(), e.String()
}

func TestCreateListRotateRevoke(t *testing.T) {
	url, _ := serve(t, setup(t))
	code, out, errOut := run("create", "-admin", url, "-name", "ci", "-owner", "acme", "-tier", "premium", "-routes", "/a", "-expires-in", "24h")
	require.Equal(t, 0, code, errOut)
	_, id, secret, err := apikeys.Parse(strings.TrimSpace(out))
	require.NoError(t, err, "stdout holds the key and nothing else")
	assert.NotContains(t, errOut, secret)

	code, out, _ = run("list", "-admin", url, "-owner", "acme")
	require.Equal(t, 0, code)
	assert.Contains(t, out, id)
	assert.NotContains(t, out, secret)
	_, out, _ = run("list", "-admin", url, "-json", "-status", "revoked")
	assert.Equal(t, "[]\n", out)

	code, out, _ = run("rotate", id, "-admin", url, "-grace", "0s")
	require.Equal(t, 0, code)
	assert.True(t, strings.HasPrefix(out, "gk_live_"+id+"_"))
	assert.NotContains(t, out, secret)

	code, out, _ = run("revoke", "-admin", url, id)
	require.Equal(t, 0, code)
	assert.Contains(t, out, "revoked")
	code, _, errOut = run("rotate", "-admin", url, id)
	assert.Equal(t, 1, code)
	assert.Contains(t, errOut, "permanent")
}

func TestBadUsage(t *testing.T) {
	setup(t)
	for _, args := range [][]string{{}, {"nope"}, {"list", "-nope"}} {
		code, _, _ := run(args...)
		assert.Equal(t, 2, code, args)
	}
	full, _, secret, err := apikeys.Generate("gk_live")
	require.NoError(t, err)
	code, _, errOut := run("revoke", full)
	assert.Equal(t, 1, code, "a full key isn't an id")
	assert.NotContains(t, errOut, secret)
	t.Setenv(AdminTokenEnv, "")
	code, _, errOut = run("list")
	assert.Equal(t, 1, code)
	assert.Contains(t, errOut, AdminTokenEnv)
}

func TestImport_NeverPrintsKeys(t *testing.T) {
	path := setup(t)
	for _, args := range [][]string{{"-dry-run"}, {}, {}} {
		code, out, errOut := run(append([]string{"import", "-from-config", "-config", path}, args...)...)
		require.Equal(t, 0, code, errOut)
		assert.Contains(t, out, "tier premium")
		assert.NotContains(t, out+errOut, legacy)
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(path), "keys.json"))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), legacy)

	_, gw := serve(t, path)
	r := gw.Keys().Verify(context.Background(), apikeys.Request{Key: legacy, Route: "/a", Method: "GET"})
	assert.True(t, r.OK(), "clients keep the key they have")
}
