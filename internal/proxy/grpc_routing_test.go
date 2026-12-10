package proxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"gatekeeper/internal/cache"
	"gatekeeper/internal/config"
	"gatekeeper/internal/grpcwire"
	"gatekeeper/internal/ratelimiter/store"
)

// namedBackend answers every call, whatever its method, with its name
// and the method: "a:/test.A/Get".
func namedBackend(t *testing.T, name string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(grpc.ForceServerCodec(rawCodec{}),
		grpc.UnknownServiceHandler(func(_ any, s grpc.ServerStream) error {
			var in []byte
			_ = s.RecvMsg(&in)
			method, _ := grpc.MethodFromServerStream(s)
			out := []byte(name + ":" + method)
			return s.SendMsg(&out)
		}))
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return "http://" + ln.Addr().String()
}

// matchRoute is a gRPC route selected by match rules alone.
func matchRoute(target string, match ...config.GRPCMatch) config.Route {
	rt := grpcRoute(target)
	rt.PathPrefix = ""
	rt.GRPC.Match = match
	return rt
}

func TestGRPC_RoutingByServiceAndMethod(t *testing.T) {
	checkLeaks(t)
	httpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "http:"+r.URL.Path)
	}))
	t.Cleanup(httpBackend.Close)

	router := newGRPCRouter(t,
		matchRoute(namedBackend(t, "prefix"), config.GRPCMatch{Prefix: "/test."}),
		matchRoute(namedBackend(t, "longer-prefix"), config.GRPCMatch{Prefix: "/test.Long"}),
		matchRoute(namedBackend(t, "service"), config.GRPCMatch{Service: "test.A"}),
		matchRoute(namedBackend(t, "method"), config.GRPCMatch{Method: "/test.A/Special"}),
		config.Route{PathPrefix: "/", Target: httpBackend.URL},
	)
	cc := startGRPCGateway(t, router)
	ctx := testCtx(t)

	for method, want := range map[string]string{
		"/test.A/Get":           "service:/test.A/Get",
		"/test.A/Special":       "method:/test.A/Special",              // exact method beats its service
		"/test.B/Get":           "prefix:/test.B/Get",                  // only the prefix matches
		"/test.LongService/Get": "longer-prefix:/test.LongService/Get", // longest prefix wins
	} {
		out, err := unary(ctx, cc, method, []byte("x"))
		require.NoError(t, err, method)
		assert.Equal(t, want, string(out), method)
	}

	// Plain HTTP requests never reach a gRPC route, even on a path its
	// rules would match.
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	resp, err := http.Post(srv.URL+"/test.A/Special", "application/json", bytes.NewReader([]byte("{}")))
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "http:/test.A/Special", string(body), "routes without a grpc section behave as before")
}

func TestGRPC_RoutingByPathPrefixAndHost(t *testing.T) {
	checkLeaks(t)
	byPrefix := grpcRoute(namedBackend(t, "path"))
	byPrefix.PathPrefix = "/test.P/"
	byHost := grpcRoute(namedBackend(t, "host"))
	byHost.Host = "grpc.example"
	router := newGRPCRouter(t, byPrefix, byHost)
	cc := startGRPCGateway(t, router)
	ctx := testCtx(t)

	out, err := unary(ctx, cc, "/test.P/Get", []byte("x"))
	require.NoError(t, err)
	assert.Equal(t, "path:/test.P/Get", string(out))

	out, err = unary(ctx, cc, "/test.Q/Get", []byte("x"), grpc.CallAuthority("grpc.example"))
	require.NoError(t, err)
	assert.Equal(t, "host:/test.Q/Get", string(out))
}

func TestGRPC_PerMethodTimeoutOverride(t *testing.T) {
	checkLeaks(t)
	slow := func(s grpc.ServerStream) error {
		dl, _ := s.Context().Deadline()
		_ = s.SendHeader(metadata.Pairs("x-left", strconv.FormatInt(int64(time.Until(dl)), 10)))
		var in []byte
		_ = s.RecvMsg(&in)
		select {
		case <-s.Context().Done():
			return s.Context().Err()
		case <-time.After(300 * time.Millisecond):
			out := []byte("done")
			return s.SendMsg(&out)
		}
	}
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Slow": slow, "/test.Echo/Other": slow})
	rt := grpcRoute(be.target())
	rt.GRPC.Methods = []config.GRPCMethod{{Method: "/test.Echo/Slow", Timeout: config.Duration{Duration: 100 * time.Millisecond}}}
	cc := startGRPCGateway(t, newGRPCRouter(t, rt))
	ctx := testCtx(t)

	start := time.Now()
	var header metadata.MD
	_, err := unary(ctx, cc, "/test.Echo/Slow", []byte("x"), grpc.Header(&header))
	assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
	assert.Less(t, time.Since(start), 280*time.Millisecond, "the method's timeout ended it")
	left, _ := strconv.ParseInt(header.Get("x-left")[0], 10, 64)
	assert.LessOrEqual(t, time.Duration(left), 100*time.Millisecond, "the backend got the method's deadline")

	out, err := unary(ctx, cc, "/test.Echo/Other", []byte("x"))
	require.NoError(t, err, "other methods keep the route's settings")
	assert.Equal(t, "done", string(out))
}

func TestGRPC_RouteTimeoutAndClientDeadline(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Hang": func(s grpc.ServerStream) error {
		<-s.Context().Done()
		return s.Context().Err()
	}})
	rt := grpcRoute(be.target())
	rt.GRPC.Timeout = config.Duration{Duration: 150 * time.Millisecond}
	cc := startGRPCGateway(t, newGRPCRouter(t, rt))

	start := time.Now()
	_, err := unary(testCtx(t), cc, "/test.Echo/Hang", []byte("x"))
	assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
	assert.Contains(t, status.Convert(err).Message(), "gateway's timeout")
	assert.Less(t, time.Since(start), time.Second)

	ctx, cancel := context.WithTimeout(testCtx(t), 50*time.Millisecond)
	defer cancel()
	start = time.Now()
	_, err = unary(ctx, cc, "/test.Echo/Hang", []byte("x"))
	assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
	assert.Less(t, time.Since(start), 140*time.Millisecond, "the client's earlier deadline wins")
}

func TestGRPC_PerMethodMessageSizeOverride(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Big": echoHandler, "/test.Echo/Small": echoHandler})
	rt := grpcRoute(be.target())
	rt.GRPC.Methods = []config.GRPCMethod{
		{Service: "test.Echo", MaxMessageBytes: 64},
		{Method: "/test.Echo/Big", MaxMessageBytes: 64 << 10}, // a method beats its service
	}
	cc := startGRPCGateway(t, newGRPCRouter(t, rt))
	ctx := testCtx(t)
	payload := bytes.Repeat([]byte("x"), 1024)

	_, err := unary(ctx, cc, "/test.Echo/Big", payload)
	require.NoError(t, err)
	_, err = unary(ctx, cc, "/test.Echo/Small", payload)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
}

func TestGRPC_ReflectionBlockedByDefault(t *testing.T) {
	checkLeaks(t)
	var reached atomic.Bool
	be := startGRPCBackend(t, map[string]grpcHandler{
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo": func(s grpc.ServerStream) error {
			reached.Store(true)
			return echoHandler(s)
		},
	})
	cc := startGRPCGateway(t, newGRPCRouter(t, grpcRoute(be.target())))
	_, err := unary(testCtx(t), cc, "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", []byte("x"))
	assert.Equal(t, codes.Unimplemented, status.Code(err), "looks like a server without reflection")
	assert.False(t, reached.Load())
	_, err = unary(testCtx(t), cc, "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo", []byte("x"))
	assert.Equal(t, codes.Unimplemented, status.Code(err), "v1alpha too")
}

func TestGRPC_ReflectionAllowed(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo": echoHandler,
	})
	rt := matchRoute(be.target(), config.GRPCMatch{Service: "test.Echo"})
	rt.GRPC.AllowReflection = true
	cc := startGRPCGateway(t, newGRPCRouter(t, rt))
	out, err := unary(testCtx(t), cc, "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", []byte("x"))
	require.NoError(t, err, "a route allowing reflection gets reflection calls its rules don't name")
	assert.Equal(t, "echo:x", string(out))
}

// grpcURL serves router over h2c and returns its base URL and an h2c
// client, for calls grpc-go won't make.
func grpcURL(t *testing.T, router http.Handler) (string, *http.Client) {
	t.Helper()
	ts := httptest.NewUnstartedServer(router)
	var p http.Protocols
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	ts.Config.Protocols = &p
	ts.Start()
	t.Cleanup(ts.Close)
	var cp http.Protocols
	cp.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: &cp}
	t.Cleanup(tr.CloseIdleConnections)
	return ts.URL, &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

// rawGRPC posts one message to path with extra headers and returns the
// response, its body read, and trailers available.
func rawGRPC(t *testing.T, c *http.Client, url string, header http.Header, msg []byte) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(grpcwire.AppendMessage(nil, msg)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := c.Do(req)
	require.NoError(t, err)
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp
}

// grpcStatusOf returns a raw response's grpc-status and grpc-message,
// from its trailers or, for a trailers-only response, its headers.
func grpcStatusOf(resp *http.Response) (string, string) {
	if s := resp.Trailer.Get("Grpc-Status"); s != "" {
		return s, grpcwire.DecodeMessage(resp.Trailer.Get("Grpc-Message"))
	}
	return resp.Header.Get("Grpc-Status"), grpcwire.DecodeMessage(resp.Header.Get("Grpc-Message"))
}

func TestGRPC_MalformedTimeoutIsRejected(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Unary": echoHandler})
	url, c := grpcURL(t, newGRPCRouter(t, grpcRoute(be.target())))
	resp := rawGRPC(t, c, url+"/test.Echo/Unary", http.Header{"Grpc-Timeout": {"soon"}}, []byte("x"))
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	code, msg := grpcStatusOf(resp)
	assert.Equal(t, strconv.Itoa(int(codes.Internal)), code)
	assert.Equal(t, "malformed grpc-timeout", msg)

	resp = rawGRPC(t, c, url+"/test.Echo/Unary", http.Header{"Grpc-Timeout": {"5S"}}, []byte("x"))
	code, _ = grpcStatusOf(resp)
	assert.Equal(t, "0", code)
}

// Even with cache enabled on the route, gRPC calls are never cached.
func TestGRPC_CallsAreNeverCached(t *testing.T) {
	checkLeaks(t)
	var calls atomic.Int32
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("backend", &calls)})
	rt := grpcRoute(be.target())
	rt.Cache = config.RouteCache{Enabled: boolPtr(true), TTL: config.Duration{Duration: time.Minute}}
	st := store.NewMemoryStore()
	t.Cleanup(func() { st.Close() })
	r, err := NewRouter([]config.Route{rt}, config.ProxyConfig{}, nil, cache.New(st))
	require.NoError(t, err)
	t.Cleanup(r.Close)
	cc := startGRPCGateway(t, r)
	for i := 0; i < 3; i++ {
		_, err := unary(testCtx(t), cc, "/test.Echo/Who", []byte("same"))
		require.NoError(t, err)
	}
	assert.Equal(t, int32(3), calls.Load(), "every call reached the backend")
}
