package proxy

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"gatekeeper/internal/config"
	"gatekeeper/internal/grpcwire"
	"gatekeeper/internal/middleware"
	"gatekeeper/internal/quota"
	"gatekeeper/internal/ratelimiter/store"
)

func exhaustedDecision(t *testing.T) *quota.Decision {
	t.Helper()
	cfg := &config.Config{
		Routes: []config.Route{{PathPrefix: "/g"}},
		Quotas: config.QuotaConfig{Enabled: true, Timezone: "UTC", OnStoreError: config.QuotaFailOpen,
			Tiers: map[string]config.QuotaLimits{"default": {"daily": 0}}},
	}
	e, err := quota.New(cfg, store.NewMemoryStore(), quota.WithLogger(log.New(io.Discard, "", 0)))
	require.NoError(t, err)
	d, err := e.Check(context.Background(), quota.Request{Route: "/g"}, quota.Client{ID: "jwt:a", Tier: "default"})
	require.NoError(t, err)
	require.False(t, d.Allowed())
	return d
}

// A gRPC call refused by a quota reaches the client as
// RESOURCE_EXHAUSTED, through GRPCErrors, with Retry-After as metadata.
func TestQuota_GRPCCallGetsResourceExhausted(t *testing.T) {
	d := exhaustedDecision(t)
	h := middleware.GRPCErrors(func(*http.Request) bool { return true })(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		quota.WriteExceeded(w, d, middleware.IsGRPCCall(r.Context()))
	}))
	req := httptest.NewRequest(http.MethodPost, "/pkg.Svc/Method", nil)
	req.Header.Set("Content-Type", "application/grpc")
	req.ProtoMajor, req.ProtoMinor = 2, 0
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, strconv.Itoa(int(codes.ResourceExhausted)), rec.Header().Get(grpcwire.HeaderStatus))
	assert.Contains(t, rec.Header().Get("Grpc-Message"), "daily quota exceeded")
	assert.NotEmpty(t, rec.Header().Get("Retry-After"))
}

// A quotaWriter under a split route's recorder is still found, so a
// gRPC call's status reaches it.
func TestQuotaWriterOf_UnwrapsRecorders(t *testing.T) {
	qw := &quotaWriter{ResponseWriter: httptest.NewRecorder()}
	vr := &variantRecorder{ResponseWriter: qw}
	assert.Same(t, qw, quotaWriterOf(vr))
	assert.Nil(t, quotaWriterOf(httptest.NewRecorder()))
}
