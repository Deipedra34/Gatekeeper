package apikeys

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/ratelimiter/store"
)

func TestGenerate_FormatAndRandomness(t *testing.T) {
	ids, secrets := map[string]bool{}, map[string]bool{}
	for range 2000 {
		full, id, secret, err := Generate("gk_live")
		require.NoError(t, err)
		require.Regexp(t, `^gk_live_[0-9a-f]{12}_[a-z2-7]{52}$`, full)
		prefix, gotID, gotSecret, err := Parse(full)
		require.NoError(t, err)
		require.Equal(t, []string{"gk_live", id, secret}, []string{prefix, gotID, gotSecret})
		ids[id], secrets[secret] = true, true
	}
	assert.Len(t, ids, 2000)
	assert.Len(t, secrets, 2000)
}

func TestParse_Malformed(t *testing.T) {
	full, _, secret, err := Generate("gk_live")
	require.NoError(t, err)
	for _, bad := range []string{"", "gk_live", full + "x", full[1 : len(full)-1], strings.ToUpper(full), " " + full, "_0123456789ab_" + secret} {
		_, _, _, err := Parse(bad)
		assert.ErrorIs(t, err, ErrMalformed)
		assert.False(t, LooksManaged(bad))
	}
}

func TestHasher(t *testing.T) {
	h := testHasher(t)
	hash := h.Hash("0123456789ab", "secret")
	assert.True(t, h.Verify("0123456789ab", "secret", hash))
	assert.False(t, h.Verify("0123456789ab", "Secret", hash))
	assert.False(t, h.Verify("0123456789ac", "secret", hash), "a hash only fits its own key")

	other, err := NewHasher([]byte(strings.Repeat("x", 32)))
	require.NoError(t, err)
	assert.False(t, other.Verify("0123456789ab", "secret", hash), "another pepper")
	_, err = NewHasher([]byte("short"))
	assert.Error(t, err)
}

// Whatever the store, a key's secret is in it only as a hash, and what
// the admin API shows doesn't have even that.
func TestStoresHoldOnlyHashes(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()
	file, err := NewFileStore(filepath.Join(t.TempDir(), "keys.json"))
	require.NoError(t, err)
	for name, ks := range map[string]Store{"kv": NewKVStore(st), "file": file} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := newTestService(t, testConfig(), ks)
			k, full := mustCreate(t, s, nil)
			_, _, secret, err := Parse(full)
			require.NoError(t, err)

			stored, err := ks.Get(t.Context(), k.ID)
			require.NoError(t, err)
			raw, err := json.Marshal(stored)
			require.NoError(t, err)
			assert.NotContains(t, string(raw), secret)
			assert.Equal(t, s.hasher.Hash(k.ID, secret), stored.Hash)

			page, err := s.List(t.Context(), Filter{})
			require.NoError(t, err)
			raw, err = json.Marshal(page)
			require.NoError(t, err)
			assert.NotContains(t, string(raw), secret)
			assert.NotContains(t, string(raw), "hash")
		})
	}
}
