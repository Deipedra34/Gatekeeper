package admin_test

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/apikeys"
)

const keysYAML = `
auth: {enabled: true}
rate_limit: {tiers: {default: {requests_per_second: 100, burst: 100}, premium: {requests_per_second: 100, burst: 100}}}
routes: [{path_prefix: /a, target: "http://127.0.0.1:1"}]
api_keys: {managed: {enabled: true, pepper_env: ADMIN_TEST_PEPPER, max_keys_per_owner: 3}}
`

func startKeys(t *testing.T) *harness {
	t.Helper()
	t.Setenv("ADMIN_TEST_PEPPER", strings.Repeat("test-pepper-", 4))
	return start(t, keysYAML, harnessOptions{})
}

func TestKeys_Lifecycle(t *testing.T) {
	h := startKeys(t)
	const keys = "/admin/v1/keys"
	assert.Equal(t, 401, h.call("POST", keys, "", `{"name":"n","owner":"acme"}`).status)

	created := h.call("POST", keys, adminToken, `{"name":"ci","owner":"acme","tier":"premium","scopes":{"methods":["get"]}}`)
	require.Equal(t, http.StatusCreated, created.status, created.raw)
	full, id := created.json["key"].(string), created.json["id"].(string)
	_, gotID, secret, err := apikeys.Parse(full)
	require.NoError(t, err)
	assert.Equal(t, id, gotID)
	assert.Equal(t, "token:ops", created.json["created_by"])
	assert.Equal(t, keys+"/"+id, created.header.Get("Location"))

	// From here on no answer holds the first secret.
	quiet := func(r response, want int) response {
		t.Helper()
		require.Equal(t, want, r.status, r.raw)
		assert.NotContains(t, r.raw, secret)
		assert.NotContains(t, r.raw, "hash")
		return r
	}
	path := keys + "/" + id
	assert.Equal(t, "active", quiet(h.call("GET", path, adminToken, ""), 200).json["status"])
	quiet(h.call("GET", keys+"?owner=acme&status=active&limit=1", adminToken, ""), 200)
	assert.EqualValues(t, 0, quiet(h.call("GET", keys+"?owner=nobody", adminToken, ""), 200).json["total"])
	assert.Equal(t, "renamed", quiet(h.call("PATCH", path, adminToken, `{"name":"renamed"}`), 200).json["name"])
	assert.Equal(t, "disabled", quiet(h.call("POST", path+"/disable", adminToken, ""), 200).json["status"])
	assert.Equal(t, "active", quiet(h.call("POST", path+"/enable", adminToken, ""), 200).json["status"])

	rotated := quiet(h.call("POST", path+"/rotate", adminToken, `{"grace_period":"1h"}`), 200)
	assert.True(t, strings.HasPrefix(rotated.json["key"].(string), "gk_live_"+id+"_"))
	assert.NotEmpty(t, rotated.json["previous_secret_expires_at"])
	assert.Equal(t, "revoked", quiet(h.call("POST", path+"/revoke", adminToken, ""), 200).json["status"])
	assert.Equal(t, "conflict", quiet(h.call("POST", path+"/rotate", adminToken, ""), 409).errorCode())

	raw, err := os.ReadFile(h.auditPath)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"target":"key `+id+`"`)
	assert.NotContains(t, string(raw), secret)
	assert.NotContains(t, string(raw), rotated.json["key"].(string))
}

func TestKeys_Refusals(t *testing.T) {
	h := startKeys(t)
	const keys = "/admin/v1/keys"
	for _, body := range []string{`{}`, `{"name":"n","owner":"a","tier":"gold"}`, `{"name":"n","owner":"a","hash":"x"}`} {
		assert.Equal(t, 400, h.call("POST", keys, adminToken, body).status, body)
	}
	for _, q := range []string{"?limit=0", "?status=odd", "?cursor=zz"} {
		assert.Equal(t, 400, h.call("GET", keys+q, adminToken, "").status, q)
	}
	assert.Equal(t, 404, h.call("GET", keys+"/0123456789ab", adminToken, "").status)
	assert.Contains(t, h.call("PUT", keys+"/0123456789ab", adminToken, "").header.Get("Allow"), "PATCH")
	for range 3 {
		require.Equal(t, 201, h.call("POST", keys, adminToken, `{"name":"n","owner":"acme"}`).status)
	}
	assert.Equal(t, 409, h.call("POST", keys, adminToken, `{"name":"n","owner":"acme"}`).status, "max_keys_per_owner")

	// A full key pasted where its id belongs isn't logged.
	pasted, _, secret, err := apikeys.Generate("gk_live")
	require.NoError(t, err)
	assert.Equal(t, 404, h.call("GET", keys+"/"+pasted, adminToken, "").status)
	raw, err := os.ReadFile(h.auditPath)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), secret)
	assert.Contains(t, string(raw), keys+"/[redacted]")
}

func TestKeys_OffIs404(t *testing.T) {
	h := start(t, "routes: [{path_prefix: /a, target: \"http://127.0.0.1:1\"}]\n", harnessOptions{})
	assert.Equal(t, 404, h.call("GET", "/admin/v1/keys", adminToken, "").status)
}
