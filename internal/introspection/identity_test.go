package introspection

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
)

func parsed(t *testing.T, body string) *Response {
	t.Helper()
	r, err := Parse([]byte(body))
	require.NoError(t, err)
	return r
}

func TestIdentify_ByTheConfiguredField(t *testing.T) {
	r := parsed(t, `{"active":true,"sub":"user-1","client_id":"app-9","username":"ada","scope":"a b"}`)
	for field, want := range map[string]string{
		config.IntrospectionIdentitySub:      "user-1",
		config.IntrospectionIdentityClientID: "app-9",
		config.IntrospectionIdentityUsername: "ada",
	} {
		id, ok := identify(config.IntrospectionConfig{IdentityField: field}, r)
		require.True(t, ok, field)
		assert.Equal(t, want, id.Client, field)
		assert.Equal(t, []string{"a", "b"}, id.Scopes)
	}

	// A client-credentials token has no sub: with identity_field sub, it's
	// refused rather than rate limited as nobody in particular.
	_, ok := identify(config.IntrospectionConfig{IdentityField: config.IntrospectionIdentitySub},
		parsed(t, `{"active":true,"client_id":"app-9"}`))
	assert.False(t, ok)
}

func TestIdentify_Tier(t *testing.T) {
	cfg := config.IntrospectionConfig{
		IdentityField: config.IntrospectionIdentitySub,
		TierClaim:     "plan",
		TierScopes: []config.IntrospectionTierScope{
			{Scope: "api:premium", Tier: "premium"},
			{Scope: "api:free", Tier: "free"},
		},
	}
	for _, tc := range []struct {
		body, tier, label string
	}{
		{`{"active":true,"sub":"a","plan":"enterprise","scope":"api:premium"}`, "enterprise", "the tier claim wins"},
		{`{"active":true,"sub":"a","scope":"x api:free api:premium"}`, "premium", "else the first matching scope, in config order"},
		{`{"active":true,"sub":"a","scope":"api:free"}`, "free", "scope"},
		{`{"active":true,"sub":"a","plan":"","scope":"api:free"}`, "free", "an empty claim is no claim"},
		{`{"active":true,"sub":"a","scope":"other"}`, "", "nothing matches: the default tier"},
	} {
		id, ok := identify(cfg, parsed(t, tc.body))
		require.True(t, ok)
		assert.Equal(t, tc.tier, id.Tier, tc.label)
	}
}

func TestForwarded_ClaimsAsHeaders(t *testing.T) {
	f := newFakeIdP(t)
	in := newIntrospector(t, cfgFor(t, f, func(c *config.IntrospectionConfig) {
		c.ForwardClaims = map[string]string{
			"sub": "X-Auth-Subject", "scope": "x-auth-scope", "groups": "X-Auth-Groups",
			"evil": "X-Auth-Evil", "big": "X-Auth-Big", "missing": "X-Auth-Missing",
		}
	}), newRecordingStore(t))

	assert.Equal(t, []string{"X-Auth-Big", "X-Auth-Evil", "X-Auth-Groups", "X-Auth-Missing", "X-Auth-Scope", "X-Auth-Subject"},
		in.ForwardHeaders(), "canonical, so stripping catches every spelling")

	h := in.Forwarded(parsed(t, `{"active":true,"sub":"alice","scope":"a b","groups":["x","y"],`+
		`"evil":"ok\r\nX-Injected: 1","big":"`+strings.Repeat("z", 5000)+`"}`))
	assert.Equal(t, http.Header{
		"X-Auth-Subject": {"alice"},
		"X-Auth-Scope":   {"a b"},
		"X-Auth-Groups":  {"x y"},
	}, h, "a value that could split the header, or an oversized one, is left out")

	none := newIntrospector(t, cfgFor(t, f), newRecordingStore(t))
	assert.Nil(t, none.Forwarded(parsed(t, `{"active":true,"sub":"alice"}`)))
	assert.Empty(t, none.ForwardHeaders())
}
