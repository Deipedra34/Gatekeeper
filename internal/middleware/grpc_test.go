package middleware

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"

	"gatekeeper/internal/metrics"
)

// grpcRequest is a gRPC call to path, as it arrives over HTTP/2.
func grpcRequest(path string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(""))
	r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
	r.Header.Set("Content-Type", "application/grpc")
	return r
}

func always(*http.Request) bool { return true }

// failWith is a handler that refuses with an HTTP error, as access
// control, auth, and the rate limiter do.
func failWith(status int, body string, header http.Header) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range header {
			w.Header()[k] = v
		}
		http.Error(w, body, status)
	})
}

func TestGRPCErrors_RefusalsBecomeTrailersOnlyStatuses(t *testing.T) {
	for status, want := range map[int]codes.Code{
		http.StatusTooManyRequests:    codes.ResourceExhausted,
		http.StatusUnauthorized:       codes.Unauthenticated,
		http.StatusForbidden:          codes.PermissionDenied,
		http.StatusServiceUnavailable: codes.Unavailable,
		http.StatusNotFound:           codes.Unimplemented,
	} {
		rec := httptest.NewRecorder()
		h := GRPCErrors(always)(failWith(status, "refused: "+http.StatusText(status), http.Header{"Retry-After": {"3"}}))
		h.ServeHTTP(rec, grpcRequest("/echo.v1.Echo/Say"))
		assert.Equal(t, http.StatusOK, rec.Code, "HTTP %d", status)
		assert.Equal(t, "application/grpc", rec.Header().Get("Content-Type"))
		assert.Equal(t, strconv.Itoa(int(want)), rec.Header().Get("Grpc-Status"), "HTTP %d", status)
		assert.Equal(t, "refused: "+http.StatusText(status), rec.Header().Get("Grpc-Message"))
		assert.Equal(t, "3", rec.Header().Get("Retry-After"), "headers go out as metadata")
		assert.Zero(t, rec.Body.Len(), "trailers-only: no body")
	}
}

func TestGRPCErrors_LongMessagesAreCut(t *testing.T) {
	rec := httptest.NewRecorder()
	GRPCErrors(always)(failWith(http.StatusForbidden, strings.Repeat("x", 2000), nil)).ServeHTTP(rec, grpcRequest("/a.B/C"))
	assert.Len(t, rec.Header().Get("Grpc-Message"), maxGRPCErrorMessage)
}

func TestGRPCErrors_GRPCResponsesPassThrough(t *testing.T) {
	rec := httptest.NewRecorder()
	GRPCErrors(always)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.True(t, IsGRPCCall(r.Context()))
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0, 0, 0, 0, 2, 'h', 'i'})
	})).ServeHTTP(rec, grpcRequest("/a.B/C"))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, []byte{0, 0, 0, 0, 2, 'h', 'i'}, rec.Body.Bytes())
	assert.Empty(t, rec.Header().Get("Grpc-Status"))
}

// Anything that isn't a gRPC call the gateway answers as gRPC is left
// exactly as it was.
func TestGRPCErrors_OtherRequestsAreUntouched(t *testing.T) {
	plain := httptest.NewRequest(http.MethodGet, "/api", nil)
	notOurs := grpcRequest("/a.B/C")
	for name, tc := range map[string]struct {
		req    *http.Request
		isGRPC func(*http.Request) bool
	}{
		"plain HTTP":                        {plain, always},
		"gRPC call routed to an HTTP route": {notOurs, func(*http.Request) bool { return false }},
		"no router":                         {notOurs, nil},
	} {
		rec := httptest.NewRecorder()
		GRPCErrors(tc.isGRPC)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.False(t, IsGRPCCall(r.Context()), name)
			http.Error(w, "slow down", http.StatusTooManyRequests)
		})).ServeHTTP(rec, tc.req)
		assert.Equal(t, http.StatusTooManyRequests, rec.Code, name)
		assert.Equal(t, "slow down\n", rec.Body.String(), name)
		assert.Empty(t, rec.Header().Get("Grpc-Status"), name)
	}
}

func TestGRPCErrors_RefusalMetrics(t *testing.T) {
	m := metrics.New()
	labels := func(*http.Request) (string, string, string) { return "grpc:echo.v1.Echo", "echo.v1.Echo", "Say" }
	h := GRPCErrors(always, WithGRPCRefusalMetrics(m, labels))(failWith(http.StatusTooManyRequests, "rate limit exceeded", nil))
	h.ServeHTTP(httptest.NewRecorder(), grpcRequest("/echo.v1.Echo/Say"))
	assert.Equal(t, 1.0, testutil.ToFloat64(m.GRPCRequests.WithLabelValues("grpc:echo.v1.Echo", "echo.v1.Echo", "Say", "RESOURCE_EXHAUSTED")))
	assert.Equal(t, 1, testutil.CollectAndCount(m.GRPCDuration))

	// Calls the relay answered are its to count.
	GRPCErrors(always, WithGRPCRefusalMetrics(m, labels))(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(httptest.NewRecorder(), grpcRequest("/echo.v1.Echo/Say"))
	assert.Equal(t, 1, testutil.CollectAndCount(m.GRPCRequests))
}

func TestRequestLogger_GRPCStatus(t *testing.T) {
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)
	chain := func(h http.Handler) http.Handler { return GRPCErrors(always)(RequestLogger(logger)(h)) }

	chain(failWith(http.StatusTooManyRequests, "rate limit exceeded", nil)).ServeHTTP(httptest.NewRecorder(), grpcRequest("/a.B/Refused"))
	chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		NoteGRPCStatus(r.Context(), codes.NotFound)
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(httptest.NewRecorder(), grpcRequest("/a.B/Relayed"))
	chain(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/plain", nil))

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	assert.Len(t, lines, 3)
	assert.Contains(t, lines[0], "/a.B/Refused")
	assert.Contains(t, lines[0], "grpc_status=RESOURCE_EXHAUSTED")
	assert.Contains(t, lines[1], "grpc_status=NOT_FOUND")
	assert.NotContains(t, lines[2], "grpc_status", "only gRPC calls get the field")
}
