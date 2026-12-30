package apikeys

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerify_Statuses(t *testing.T) {
	s, _, c := newTestService(t, testConfig(), nil)
	ctx := t.Context()
	k, full := mustCreate(t, s, nil)
	r := verify(s, full)
	require.True(t, r.OK())
	assert.Equal(t, "acme", r.Key.Owner)

	_, err := s.Disable(ctx, k.ID)
	require.NoError(t, err)
	assert.Equal(t, ReasonDisabled, verify(s, full).Reason)
	_, err = s.Enable(ctx, k.ID)
	require.NoError(t, err)
	assert.True(t, verify(s, full).OK())
	_, err = s.Revoke(ctx, k.ID)
	require.NoError(t, err)
	assert.Equal(t, ReasonRevoked, verify(s, full).Reason)
	_, err = s.Enable(ctx, k.ID)
	assert.ErrorIs(t, err, ErrRevoked, "revoking is permanent")
	_, err = s.Revoke(ctx, k.ID)
	assert.NoError(t, err, "revoking twice is fine")

	at := c.now().Add(time.Minute)
	_, full = mustCreate(t, s, func(sp *Spec) { sp.ExpiresAt = &at })
	assert.True(t, verify(s, full).OK())
	c.add(time.Minute)
	assert.Equal(t, ReasonExpired, verify(s, full).Reason, "without waiting for the cache")
}

// A wrong secret and an id that doesn't exist must be told apart by
// nothing, and a wrong secret must not reveal the key's status.
func TestVerify_UnknownIsUniform(t *testing.T) {
	s, _, _ := newTestService(t, testConfig(), nil)
	k, full := mustCreate(t, s, nil)
	_, err := s.Revoke(t.Context(), k.ID)
	require.NoError(t, err)
	_, _, secret, _ := Parse(full)
	other, _, _, _ := Generate("gk_live")
	for _, key := range []string{
		strings.Replace(full, secret, strings.Repeat("a", SecretLength), 1),
		strings.Replace(full, "gk_live", "gk_test", 1),
		other, "whatever", strings.Repeat("x", 600),
	} {
		assert.Equal(t, Result{Reason: ReasonUnknown}, verify(s, key))
	}
}

func TestVerify_ScopesAndCIDRs(t *testing.T) {
	s, _, _ := newTestService(t, testConfig(), nil)
	check := func(key, ip, route, method string) Reason {
		return s.Verify(t.Context(), Request{Key: key, IP: netip.MustParseAddr(ip), Route: route, Method: method}).Reason
	}
	_, key := mustCreate(t, s, func(sp *Spec) {
		sp.Scopes = Scopes{Groups: []string{"readers"}, Methods: []string{"get"}}
		sp.AllowedCIDRs = []string{"10.1.2.3/8", "2001:db8::1"}
	})
	assert.Empty(t, check(key, "10.9.9.9", "/b", "GET"))
	assert.Empty(t, check(key, "::ffff:10.9.9.9", "/b", "GET"))
	assert.Empty(t, check(key, "2001:db8::1", "/b", "GET"))
	assert.Equal(t, ReasonScope, check(key, "10.9.9.9", "/a", "GET"))
	assert.Equal(t, ReasonScope, check(key, "10.9.9.9", "/b", "POST"))
	assert.Equal(t, ReasonCIDR, check(key, "11.0.0.1", "/b", "GET"))
	assert.Equal(t, ReasonCIDR, check(key, "2001:db8::2", "/b", "GET"))
	r := s.Verify(t.Context(), Request{Key: key, Route: "/b", Method: "GET"})
	assert.Equal(t, ReasonCIDR, r.Reason, "an unknown address is in no range")
	assert.True(t, r.Forbidden())

	_, key = mustCreate(t, s, func(sp *Spec) { sp.Scopes.Routes = []string{"/a"} })
	assert.Empty(t, check(key, "10.9.9.9", "/a", "DELETE"))
	assert.Equal(t, ReasonScope, check(key, "10.9.9.9", "/b", "GET"))
}

func TestRotate_Grace(t *testing.T) {
	s, _, c := newTestService(t, testConfig(), nil)
	ctx := t.Context()
	k, first := mustCreate(t, s, nil)
	_, second, err := s.Rotate(ctx, k.ID, nil)
	require.NoError(t, err)
	assert.NotEqual(t, first, second)
	assert.True(t, verify(s, first).OK())
	assert.True(t, verify(s, second).OK())
	c.add(time.Hour)
	assert.Equal(t, ReasonUnknown, verify(s, first).Reason, "the grace period is over")
	assert.True(t, verify(s, second).OK())

	none := time.Duration(0)
	_, third, err := s.Rotate(ctx, k.ID, &none)
	require.NoError(t, err)
	assert.Equal(t, ReasonUnknown, verify(s, second).Reason)
	assert.True(t, verify(s, third).OK())

	_, fourth, err := s.Rotate(ctx, k.ID, nil)
	require.NoError(t, err)
	_, err = s.Revoke(ctx, k.ID)
	require.NoError(t, err)
	assert.Equal(t, ReasonRevoked, verify(s, third).Reason, "revoking ends the grace period too")
	assert.Equal(t, ReasonRevoked, verify(s, fourth).Reason)
	_, _, err = s.Rotate(ctx, k.ID, nil)
	assert.ErrorIs(t, err, ErrRevoked)
	long := MaxRotationGrace + 1
	_, _, err = s.Rotate(ctx, k.ID, &long)
	assert.ErrorIs(t, err, ErrInvalid)
}

func TestVerify_FailedLookupsAreLimited(t *testing.T) {
	cfg := testConfig()
	cfg.APIKeys.Managed.MaxFailedLookups = 3
	s, cs, c := newTestService(t, cfg, nil)
	_, good := mustCreate(t, s, nil)
	for range 3 {
		bad, _, _, _ := Generate("gk_live")
		assert.Equal(t, ReasonUnknown, verify(s, bad).Reason)
	}
	reads := cs.gets.Load()
	bad, _, _, _ := Generate("gk_live")
	r := verify(s, bad)
	assert.Equal(t, ReasonRateLimited, r.Reason)
	assert.Greater(t, r.RetryAfter, time.Duration(0))
	assert.Equal(t, reads, cs.gets.Load(), "a blocked address costs no lookup")
	elsewhere := s.Verify(t.Context(), Request{Key: good, IP: netip.MustParseAddr("192.0.2.2"), Route: "/a", Method: "GET"})
	assert.True(t, elsewhere.OK())
	c.add(time.Minute)
	assert.True(t, verify(s, good).OK())
}

func TestCache_TTLAndNegative(t *testing.T) {
	cfg := testConfig()
	cfg.APIKeys.Managed.CacheTTL.Duration = time.Minute
	cfg.APIKeys.Managed.NegativeCacheTTL.Duration = time.Minute
	s, cs, c := newTestService(t, cfg, nil)
	_, good := mustCreate(t, s, nil)
	bad, _, _, _ := Generate("gk_live")
	for _, key := range []string{good, bad} {
		start := cs.gets.Load()
		for range 5 {
			verify(s, key)
		}
		assert.Equal(t, start+1, cs.gets.Load())
		c.add(time.Minute)
		verify(s, key)
		assert.Equal(t, start+2, cs.gets.Load(), "read again after the TTL")
	}
}

func TestLRU_EvictsLeastRecentlyUsed(t *testing.T) {
	l := newLRU[int](2)
	l.put("a", 1)
	l.put("b", 2)
	l.get("a")
	l.put("c", 3)
	_, ok := l.get("b")
	assert.False(t, ok)
	v, ok := l.get("a")
	assert.True(t, ok)
	assert.Equal(t, 1, v)
	assert.Equal(t, 2, l.len())
}

func TestLookup_ConcurrentRequestsShareOneRead(t *testing.T) {
	s, cs, _ := newTestService(t, testConfig(), nil)
	_, full := mustCreate(t, s, nil)
	cs.slow = 100 * time.Millisecond
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { assert.True(t, verify(s, full).OK()) })
	}
	wg.Wait()
	assert.EqualValues(t, 1, cs.gets.Load())
}

func TestStoreDown_ServesCachedForAWhile(t *testing.T) {
	cfg := testConfig()
	cfg.APIKeys.Managed.CacheTTL.Duration = time.Minute
	cfg.APIKeys.Managed.StaleGrace.Duration = 5 * time.Minute
	s, cs, c := newTestService(t, cfg, nil)
	_, cached := mustCreate(t, s, nil)
	_, uncached := mustCreate(t, s, nil)
	require.True(t, verify(s, cached).OK())
	cs.down.Store(true)
	c.add(2 * time.Minute)
	assert.True(t, verify(s, cached).OK())
	assert.Equal(t, ReasonUnavailable, verify(s, uncached).Reason, "fail closed")
	c.add(3 * time.Minute)
	assert.Equal(t, ReasonUnavailable, verify(s, cached).Reason, "not past stale_grace")
	cs.down.Store(false)
	assert.True(t, verify(s, cached).OK())
	assert.True(t, verify(s, uncached).OK())
}
