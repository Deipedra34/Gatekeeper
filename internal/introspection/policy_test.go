package introspection

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	r, err := Parse([]byte(`{"active":true,"scope":"a b  c","client_id":"app","username":"al","sub":"alice",
		"aud":["api","web"],"iss":"https://idp","token_type":"Bearer","exp":1900000000.9,"nbf":1700000000,"iat":1700000000,
		"plan":"premium","n":42,"flag":true,"groups":["x","y"],"obj":{"k":1}}`))
	require.NoError(t, err)
	assert.True(t, r.Active)
	assert.Equal(t, []string{"a", "b", "c"}, r.Scopes())
	assert.True(t, r.HasScope("b"))
	assert.False(t, r.HasScope("a b"))
	assert.Equal(t, "app", r.ClientID)
	assert.Equal(t, "al", r.Username)
	assert.Equal(t, "alice", r.Subject)
	assert.Equal(t, []string{"api", "web"}, r.Audience)
	assert.Equal(t, "https://idp", r.Issuer)
	assert.EqualValues(t, 1900000000, r.Expires, "fractional NumericDates are accepted")
	assert.EqualValues(t, 1700000000, r.NotBefore)

	for field, want := range map[string]string{"plan": "premium", "n": "42", "flag": "true", "groups": "x y"} {
		got, ok := r.Field(field)
		assert.True(t, ok, field)
		assert.Equal(t, want, got, field)
	}
	_, ok := r.Field("obj")
	assert.False(t, ok, "objects aren't turned into strings")
	_, ok = r.Field("missing")
	assert.False(t, ok)

	r, err = Parse([]byte(`{"active":true,"aud":"api"}`))
	require.NoError(t, err)
	assert.Equal(t, []string{"api"}, r.Audience, "a single audience as a string")

	r, err = Parse([]byte(`{"active":false}`))
	require.NoError(t, err)
	assert.False(t, r.Active)
}

func TestParse_MalformedResponsesAreNeverActive(t *testing.T) {
	for _, body := range []string{
		``, `null`, `[]`, `"active"`, `{"active":"true"}`, `{"sub":"alice"}`, `{"active":1}`, `{"active":true`,
	} {
		_, err := Parse([]byte(body))
		assert.ErrorIs(t, err, ErrUnavailable, "%q is no answer at all", body)
	}
}

func TestPolicy_Check(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	active := func(edit func(*Response)) *Response {
		r := &Response{Active: true, Scope: "orders:read orders:write", Audience: []string{"gatekeeper", "other"},
			Issuer: "https://idp", Expires: now.Add(time.Hour).Unix(), NotBefore: now.Add(-time.Hour).Unix()}
		if edit != nil {
			edit(r)
		}
		return r
	}
	full := Policy{Issuer: "https://idp", Audience: "gatekeeper", Scopes: []string{"orders:read"}}

	for _, tc := range []struct {
		name   string
		policy Policy
		resp   *Response
		want   string
	}{
		{"accepted", full, active(nil), ""},
		{"no policy", Policy{}, active(func(r *Response) { r.Issuer, r.Audience, r.Scope = "", nil, "" }), ""},
		{"inactive", full, active(func(r *Response) { r.Active = false }), ReasonInactive},
		{"expired", full, active(func(r *Response) { r.Expires = now.Add(-time.Second).Unix() }), ReasonExpired},
		{"expiring this second", full, active(func(r *Response) { r.Expires = now.Unix() }), ReasonExpired},
		{"no exp", full, active(func(r *Response) { r.Expires = 0 }), ""},
		{"not yet valid", full, active(func(r *Response) { r.NotBefore = now.Add(time.Minute).Unix() }), ReasonNotYetValid},
		{"wrong issuer", full, active(func(r *Response) { r.Issuer = "https://evil" }), ReasonWrongIssuer},
		{"no issuer", full, active(func(r *Response) { r.Issuer = "" }), ReasonWrongIssuer},
		{"wrong audience", full, active(func(r *Response) { r.Audience = []string{"other"} }), ReasonWrongAudience},
		{"no audience", full, active(func(r *Response) { r.Audience = nil }), ReasonWrongAudience},
		{"missing scope", full, active(func(r *Response) { r.Scope = "orders:write" }), ReasonInsufficientScope},
		{"scope prefix isn't a scope", full, active(func(r *Response) { r.Scope = "orders:readonly" }), ReasonInsufficientScope},
		{"all scopes needed", Policy{Scopes: []string{"orders:read", "admin"}}, active(nil), ReasonInsufficientScope},
	} {
		assert.Equal(t, tc.want, tc.policy.Check(tc.resp, now), tc.name)
	}

	withLeeway := Policy{Leeway: 30 * time.Second}
	justExpired := active(func(r *Response) { r.Expires = now.Add(-10 * time.Second).Unix() })
	assert.Equal(t, "", withLeeway.Check(justExpired, now), "within the leeway")
	early := active(func(r *Response) { r.NotBefore = now.Add(10 * time.Second).Unix() })
	assert.Equal(t, "", withLeeway.Check(early, now))
}
