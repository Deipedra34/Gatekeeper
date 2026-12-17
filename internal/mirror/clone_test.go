package mirror

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSnapshot_IsIndependentOfThePrimary(t *testing.T) {
	body := []byte(`{"order":42}`)
	req := httptest.NewRequest(http.MethodPost, "http://gateway/api/orders?id=7", bytes.NewReader(body))
	req.Host = "api.example.com"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer secret")

	snap := NewSnapshot(req, body, NewHeaderPolicy(nil, false))
	req.URL.Path = "/changed"
	req.Header.Set("Content-Type", "text/plain")

	assert.Equal(t, "/api/orders", snap.URL.Path)
	assert.Equal(t, "id=7", snap.URL.RawQuery)
	assert.Equal(t, "application/json", snap.Header.Get("Content-Type"))
	assert.Empty(t, snap.Header.Get("Authorization"))
	assert.Equal(t, "api.example.com", snap.Host)
	assert.Equal(t, http.MethodPost, snap.Method)
}

func TestSnapshot_RequestsHaveTheirOwnBodyAndHeaders(t *testing.T) {
	body := []byte("hello mirror")
	src := httptest.NewRequest(http.MethodPut, "/upload", nil)
	src.Header.Set("X-Tenant", "acme")
	snap := NewSnapshot(src, body, NewHeaderPolicy(nil, false))

	r1 := snap.Request(context.Background(), "id-1", "")
	r2 := snap.Request(context.Background(), "id-2", "")
	b1, err := io.ReadAll(r1.Body)
	require.NoError(t, err)
	b2, err := io.ReadAll(r2.Body)
	require.NoError(t, err)
	assert.Equal(t, "hello mirror", string(b1))
	assert.Equal(t, "hello mirror", string(b2), "each request reads its own copy")
	assert.EqualValues(t, len(body), r1.ContentLength)
	assert.Equal(t, "hello mirror", string(body), "the primary's buffer is untouched")

	r1.Header.Set("X-Tenant", "changed")
	assert.Equal(t, "acme", r2.Header.Get("X-Tenant"))
	assert.Equal(t, "acme", snap.Header.Get("X-Tenant"))

	gb, err := r1.GetBody()
	require.NoError(t, err)
	again, _ := io.ReadAll(gb)
	assert.Equal(t, "hello mirror", string(again), "GetBody replays it")
}

func TestSnapshot_MarksMirroredRequests(t *testing.T) {
	src := httptest.NewRequest(http.MethodGet, "/x", nil)
	src.Header.Set(HeaderMirror, "forged")
	src.Header.Set(HeaderMirrorID, "forged")
	snap := NewSnapshot(src, nil, NewHeaderPolicy(nil, false))
	req := snap.Request(context.Background(), "abc", "")
	assert.Equal(t, "true", req.Header.Get(HeaderMirror))
	assert.Equal(t, "abc", req.Header.Get(HeaderMirrorID))
	assert.True(t, IsMirrored(req))
	assert.Equal(t, http.NoBody, req.Body)
	assert.Equal(t, []string{""}, req.Header["User-Agent"], "net/http adds no User-Agent of its own")
}

func TestSnapshot_HostOverride(t *testing.T) {
	src := httptest.NewRequest(http.MethodGet, "/x", nil)
	src.Host = "api.example.com"
	snap := NewSnapshot(src, nil, NewHeaderPolicy(nil, false))
	assert.Equal(t, "api.example.com", snap.Request(context.Background(), "1", "").Host)
	assert.Equal(t, "shadow.internal:8443", snap.Request(context.Background(), "1", "shadow.internal:8443").Host)
}

func TestNewID(t *testing.T) {
	a, b := NewID(), NewID()
	assert.Len(t, a, 32)
	assert.NotEqual(t, a, b)
}

func TestBodyFits(t *testing.T) {
	assert.True(t, BodyFits(0, nil, 10))
	assert.True(t, BodyFits(10, make([]byte, 10), 10))
	assert.False(t, BodyFits(11, make([]byte, 11), 10), "over the cap")
	assert.False(t, BodyFits(1<<30, nil, 10), "a declared length over the cap is enough")
	assert.True(t, BodyFits(-1, make([]byte, 9), 10), "unknown length: judged by what was read")
	assert.False(t, BodyFits(-1, make([]byte, 11), 10), "unknown length beyond the cap")
}
