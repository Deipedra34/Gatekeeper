package apikeys

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/ratelimiter/store"
)

// Two instances on one Redis: a key revoked on one stops working on the
// other, which has it cached for an hour, within the documented bound.
func TestRevocationReachesOtherInstances(t *testing.T) {
	mr := miniredis.RunT(t)
	instance := func() *Service {
		st := store.NewRedisStore(mr.Addr(), "", 0, time.Second)
		t.Cleanup(func() { st.Close() })
		cfg := testConfig()
		cfg.APIKeys.Managed.PollInterval.Duration = 200 * time.Millisecond
		s, _, _ := newTestService(t, cfg, NewKVStore(st))
		s.verifier.now = time.Now
		return s
	}
	a, b := instance(), instance()
	k, full := mustCreate(t, a, nil)
	require.True(t, verify(b, full).OK())
	_, err := a.Revoke(t.Context(), k.ID)
	require.NoError(t, err)
	assert.Equal(t, ReasonRevoked, verify(a, full).Reason, "at once where it was revoked")
	assert.Eventually(t, func() bool { return verify(b, full).Reason == ReasonRevoked }, 2*time.Second, 20*time.Millisecond)
	assert.Positive(t, testutil.CollectAndCount(b.metrics.ManagedKeyPropagation))
}

func TestLastUsed_IsBatched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	file, err := NewFileStore(path)
	require.NoError(t, err)
	s, _, c := newTestService(t, testConfig(), file)
	k, full := mustCreate(t, s, nil)
	before, err := file.Version(t.Context())
	require.NoError(t, err)
	for range 10 {
		require.True(t, verify(s, full).OK())
	}
	got, err := s.Get(t.Context(), k.ID)
	require.NoError(t, err)
	assert.Nil(t, got.LastUsedAt, "not written by requests")
	s.flush()
	got, err = s.Get(t.Context(), k.ID)
	require.NoError(t, err)
	require.NotNil(t, got.LastUsedAt)
	assert.WithinDuration(t, c.now(), *got.LastUsedAt, time.Second)
	after, err := file.Version(t.Context())
	require.NoError(t, err)
	assert.Equal(t, before, after, "caches stay valid")
}

func TestCreate_Validation(t *testing.T) {
	s, _, c := newTestService(t, testConfig(), nil)
	past := c.now().Add(-time.Second)
	for name, edit := range map[string]func(*Spec){
		"no name":       func(sp *Spec) { sp.Name = " " },
		"no owner":      func(sp *Spec) { sp.Owner = "" },
		"bad owner":     func(sp *Spec) { sp.Owner = "a/b" },
		"no such tier":  func(sp *Spec) { sp.Tier = "gold" },
		"no such route": func(sp *Spec) { sp.Scopes.Routes = []string{"/zzz"} },
		"no such group": func(sp *Spec) { sp.Scopes.Groups = []string{"zzz"} },
		"bad method":    func(sp *Spec) { sp.Scopes.Methods = []string{"FETCH"} },
		"bad cidr":      func(sp *Spec) { sp.AllowedCIDRs = []string{"10.0.0.0/99"} },
		"expired":       func(sp *Spec) { sp.ExpiresAt = &past },
	} {
		sp := Spec{Name: "n", Owner: "acme"}
		edit(&sp)
		_, _, err := s.Create(t.Context(), sp, "")
		assert.ErrorIs(t, err, ErrInvalid, name)
	}
}

func TestOwnerLimit(t *testing.T) {
	cfg := testConfig()
	cfg.APIKeys.Managed.MaxKeysPerOwner = 2
	file, err := NewFileStore(filepath.Join(t.TempDir(), "keys.json"))
	require.NoError(t, err)
	s, _, c := newTestService(t, cfg, file)
	at := c.now().Add(time.Minute)
	expiring, _ := mustCreate(t, s, func(sp *Spec) { sp.ExpiresAt = &at })
	second, _ := mustCreate(t, s, nil)
	_, err = s.Disable(t.Context(), second.ID)
	require.NoError(t, err)
	_, _, err = s.Create(t.Context(), Spec{Name: "n", Owner: "acme"}, "")
	assert.ErrorIs(t, err, ErrOwnerLimit, "a disabled key counts")
	mustCreate(t, s, func(sp *Spec) { sp.Owner = "other" })
	c.add(time.Hour)
	mustCreate(t, s, nil) // the expired one no longer counts
	later := c.now().Add(time.Hour)
	_, err = s.Update(t.Context(), expiring.ID, Patch{ExpiresAt: OptionalTime{Set: true, Time: &later}})
	assert.ErrorIs(t, err, ErrOwnerLimit, "extending an expired key brings it back")
}

func TestUpdate(t *testing.T) {
	s, _, c := newTestService(t, testConfig(), nil)
	at := c.now().Add(time.Hour)
	k, full := mustCreate(t, s, func(sp *Spec) { sp.ExpiresAt = &at; sp.Scopes.Routes = []string{"/a"} })
	var p Patch
	require.NoError(t, json.Unmarshal([]byte(`{"name":"new","tier":"premium","expires_at":null}`), &p))
	got, err := s.Update(t.Context(), k.ID, p)
	require.NoError(t, err)
	assert.Equal(t, "new", got.Name)
	assert.Equal(t, "premium", got.Tier)
	assert.Nil(t, got.ExpiresAt)
	assert.Equal(t, []string{"/a"}, got.Scopes.Routes, "left alone")
	assert.True(t, verify(s, full).OK())

	require.NoError(t, json.Unmarshal([]byte(`{"scopes":{"routes":["/b"]}}`), &p))
	_, err = s.Update(t.Context(), k.ID, p)
	require.NoError(t, err)
	assert.Equal(t, ReasonScope, verify(s, full).Reason, "takes effect at once")
}

func TestList_FiltersAndPages(t *testing.T) {
	s, _, _ := newTestService(t, testConfig(), nil)
	for i := range 5 {
		mustCreate(t, s, func(sp *Spec) { sp.Owner = "o" + strconv.Itoa(i%2) })
	}
	p, err := s.List(t.Context(), Filter{Owner: "o0"})
	require.NoError(t, err)
	assert.Len(t, p.Keys, 3)
	seen, f := map[string]bool{}, Filter{Limit: 2}
	for {
		p, err := s.List(t.Context(), f)
		require.NoError(t, err)
		assert.Equal(t, 5, p.Total)
		for _, k := range p.Keys {
			seen[k.ID] = true
		}
		if f.After = p.Next; p.Next == "" {
			break
		}
	}
	assert.Len(t, seen, 5)
}

func TestImportConfig(t *testing.T) {
	cfg := testConfig()
	cfg.Auth.APIKeys = []string{"legacy-key-one", "legacy-key-two"}
	cfg.RateLimit.Scope = "api_key"
	cfg.RateLimit.Clients = map[string]string{"legacy-key-one": "premium"}
	file, err := NewFileStore(filepath.Join(t.TempDir(), "keys.json"))
	require.NoError(t, err)
	s, _, _ := newTestService(t, cfg, file)

	done, err := ImportConfig(t.Context(), cfg, file, s.hasher, true)
	require.NoError(t, err)
	require.Len(t, done, 2)
	assert.Equal(t, ReasonUnknown, verify(s, "legacy-key-one").Reason, "a dry run stores nothing")
	done, err = ImportConfig(t.Context(), cfg, file, s.hasher, false)
	require.NoError(t, err)
	s.verifier.Purge()
	r := verify(s, "legacy-key-one")
	require.True(t, r.OK())
	assert.Equal(t, "premium", r.Key.Tier)
	assert.Equal(t, done[0].ID, r.Key.ID)

	_, rotated, err := s.Rotate(t.Context(), done[0].ID, nil)
	require.NoError(t, err)
	assert.True(t, LooksManaged(rotated))
	assert.True(t, verify(s, rotated).OK())
	assert.True(t, verify(s, "legacy-key-one").OK(), "in its grace period")

	done, err = ImportConfig(t.Context(), cfg, file, s.hasher, false)
	require.NoError(t, err)
	assert.True(t, done[0].Existed)
	raw, err := json.Marshal(done)
	require.NoError(t, err)
	assert.False(t, bytes.Contains(raw, []byte("legacy")))
}

func TestStats(t *testing.T) {
	s, _, c := newTestService(t, testConfig(), nil)
	at := c.now().Add(time.Hour)
	mustCreate(t, s, func(sp *Spec) { sp.ExpiresAt = &at })
	mustCreate(t, s, func(sp *Spec) { sp.Tier = "premium" })
	k, _ := mustCreate(t, s, nil)
	_, err := s.Revoke(t.Context(), k.ID)
	require.NoError(t, err)
	s.countKeys(t.Context())
	st, ok := s.Stats()
	require.True(t, ok)
	assert.Equal(t, map[string]int{"default": 1, "premium": 1}, st.ActiveByTier)
	assert.Equal(t, 1, st.ExpiringSoon)
}

func TestLoadPepper_ErrorsDontHoldIt(t *testing.T) {
	t.Setenv("P", "too-short")
	m := testConfig().APIKeys.Managed
	m.PepperEnv = "P"
	_, err := LoadPepper(m)
	require.Error(t, err)
	assert.False(t, strings.Contains(err.Error(), "too-short"))
}
