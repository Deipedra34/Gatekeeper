package grpcwire

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
)

func TestIsGRPC(t *testing.T) {
	call := func(method string, major int, ct string) *http.Request {
		r := httptest.NewRequest(method, "/echo.v1.Echo/Say", nil)
		r.ProtoMajor = major
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		return r
	}
	assert.True(t, IsGRPC(call(http.MethodPost, 2, "application/grpc")))
	assert.True(t, IsGRPC(call(http.MethodPost, 2, "application/grpc+proto")))
	assert.True(t, IsGRPC(call(http.MethodPost, 2, "application/grpc;charset=utf-8")))
	assert.False(t, IsGRPC(call(http.MethodPost, 2, "application/grpc-web")), "gRPC-Web is not gRPC")
	assert.False(t, IsGRPC(call(http.MethodPost, 2, "application/json")))
	assert.False(t, IsGRPC(call(http.MethodPost, 1, "application/grpc")), "gRPC needs HTTP/2")
	assert.False(t, IsGRPC(call(http.MethodGet, 2, "application/grpc")))
	assert.False(t, IsGRPC(call(http.MethodPost, 2, "")))
}

func TestSplitMethod(t *testing.T) {
	for path, want := range map[string][2]string{
		"/echo.v1.Echo/Say":            {"echo.v1.Echo", "Say"},
		"/grpc.health.v1.Health/Check": {"grpc.health.v1.Health", "Check"},
		"/Service/Method":              {"Service", "Method"},
	} {
		service, method, ok := SplitMethod(path)
		assert.True(t, ok, path)
		assert.Equal(t, want[0], service, path)
		assert.Equal(t, want[1], method, path)
	}
	for _, path := range []string{"", "/", "echo.v1.Echo/Say", "/echo.v1.Echo", "/echo.v1.Echo/", "//Say", "/a/b/c"} {
		_, _, ok := SplitMethod(path)
		assert.False(t, ok, "%q", path)
	}
}

func TestCodeNames(t *testing.T) {
	assert.Equal(t, "OK", CodeName(codes.OK))
	assert.Equal(t, "CANCELLED", CodeName(codes.Canceled))
	assert.Equal(t, "RESOURCE_EXHAUSTED", CodeName(codes.ResourceExhausted))
	assert.Equal(t, "UNAUTHENTICATED", CodeName(codes.Unauthenticated))
	assert.Equal(t, "UNAVAILABLE", CodeName(codes.Unavailable))
	assert.Equal(t, "99", CodeName(codes.Code(99)), "an unknown code is its number")
}

func TestIsServerError(t *testing.T) {
	for _, c := range []codes.Code{codes.Unknown, codes.DeadlineExceeded, codes.Unimplemented, codes.Internal, codes.Unavailable, codes.DataLoss} {
		assert.True(t, IsServerError(c), CodeName(c))
	}
	for _, c := range []codes.Code{codes.OK, codes.Canceled, codes.InvalidArgument, codes.NotFound, codes.PermissionDenied, codes.ResourceExhausted, codes.Unauthenticated} {
		assert.False(t, IsServerError(c), CodeName(c))
	}
}

func TestParseCode(t *testing.T) {
	c, ok := ParseCode("14")
	assert.True(t, ok)
	assert.Equal(t, codes.Unavailable, c)
	c, ok = ParseCode(" 0 ")
	assert.True(t, ok)
	assert.Equal(t, codes.OK, c)
	for _, s := range []string{"", "x", "-1", "1.5"} {
		_, ok := ParseCode(s)
		assert.False(t, ok, "%q", s)
	}
}

// The gateway's own refusals map to the codes gRPC clients expect.
func TestFromHTTPStatus(t *testing.T) {
	for status, want := range map[int]codes.Code{
		http.StatusBadRequest:            codes.Internal,
		http.StatusUnauthorized:          codes.Unauthenticated,
		http.StatusForbidden:             codes.PermissionDenied,
		http.StatusNotFound:              codes.Unimplemented,
		http.StatusMethodNotAllowed:      codes.Unimplemented,
		http.StatusRequestTimeout:        codes.DeadlineExceeded,
		http.StatusRequestEntityTooLarge: codes.ResourceExhausted,
		http.StatusTooManyRequests:       codes.ResourceExhausted,
		499:                              codes.Canceled,
		http.StatusInternalServerError:   codes.Internal,
		http.StatusNotImplemented:        codes.Unimplemented,
		http.StatusBadGateway:            codes.Unavailable,
		http.StatusServiceUnavailable:    codes.Unavailable,
		http.StatusGatewayTimeout:        codes.DeadlineExceeded,
		http.StatusTeapot:                codes.Unknown,
	} {
		assert.Equal(t, want, FromHTTPStatus(status), "HTTP %d", status)
	}
}

func TestHTTPStatus(t *testing.T) {
	assert.Equal(t, http.StatusOK, HTTPStatus(codes.OK))
	assert.Equal(t, http.StatusServiceUnavailable, HTTPStatus(codes.Unavailable))
	assert.Equal(t, http.StatusGatewayTimeout, HTTPStatus(codes.DeadlineExceeded))
	assert.Equal(t, http.StatusTooManyRequests, HTTPStatus(codes.ResourceExhausted))
	assert.Equal(t, http.StatusInternalServerError, HTTPStatus(codes.DataLoss))
	assert.Equal(t, 499, HTTPStatus(codes.Canceled))
	for c := codes.OK; c <= codes.Unauthenticated; c++ {
		if IsServerError(c) {
			assert.GreaterOrEqual(t, HTTPStatus(c), 500, CodeName(c))
		} else {
			assert.Less(t, HTTPStatus(c), 500, CodeName(c))
		}
	}
}

func TestMessageEncoding(t *testing.T) {
	for _, msg := range []string{"", "plain text", "100% done", "naïve ü", "line\nbreak", "\x00\xff"} {
		enc := EncodeMessage(msg)
		for i := 0; i < len(enc); i++ {
			assert.True(t, enc[i] >= 0x20 && enc[i] <= 0x7e, "%q encodes to printable ASCII", msg)
		}
		assert.Equal(t, msg, DecodeMessage(enc))
	}
	assert.Equal(t, "100%25 done", EncodeMessage("100% done"))
	assert.Equal(t, "bad %zz escape %4", DecodeMessage("bad %zz escape %4"), "malformed escapes are kept")
}

func TestWriteTrailersOnly(t *testing.T) {
	rec := httptest.NewRecorder()
	rec.Header().Set("Retry-After", "1")
	rec.Header().Set("Content-Length", "12")
	WriteTrailersOnly(rec, codes.ResourceExhausted, "rate limit exceeded ü")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "application/grpc", rec.Header().Get("Content-Type"))
	assert.Equal(t, "8", rec.Header().Get("Grpc-Status"))
	assert.Equal(t, "rate limit exceeded %C3%BC", rec.Header().Get("Grpc-Message"))
	assert.Equal(t, "1", rec.Header().Get("Retry-After"), "headers set along the way go out as metadata")
	assert.Empty(t, rec.Header().Get("Content-Length"))
	assert.Zero(t, rec.Body.Len())
}

func TestSetTrailerStatus(t *testing.T) {
	h := http.Header{}
	SetTrailerStatus(h, codes.NotFound, "no such thing")
	assert.Equal(t, "5", h.Get(http.TrailerPrefix+"Grpc-Status"))
	assert.Equal(t, "no such thing", h.Get(http.TrailerPrefix+"Grpc-Message"))
	h = http.Header{}
	SetTrailerStatus(h, codes.OK, "")
	assert.Equal(t, "0", h.Get(http.TrailerPrefix+"Grpc-Status"))
	assert.NotContains(t, h, http.TrailerPrefix+"Grpc-Message")
}
