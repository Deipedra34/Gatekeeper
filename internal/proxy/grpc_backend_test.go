package proxy

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"gatekeeper/internal/config"
)

// nameEcho answers each message of a stream with the backend's name.
func nameEcho(name string, calls *atomic.Int32) grpcHandler {
	return func(s grpc.ServerStream) error {
		if calls != nil {
			calls.Add(1)
		}
		for {
			var in []byte
			if err := s.RecvMsg(&in); err != nil {
				return nil
			}
			out := []byte(name)
			if err := s.SendMsg(&out); err != nil {
				return err
			}
		}
	}
}

// failing answers every call with code, counting the calls.
func failing(code codes.Code, calls *atomic.Int32) grpcHandler {
	return func(grpc.ServerStream) error {
		calls.Add(1)
		return status.Error(code, "backend says "+code.String())
	}
}

func proxyConfig(retries int, timeout time.Duration) config.ProxyConfig {
	return config.ProxyConfig{
		Timeout: config.Duration{Duration: timeout},
		Retry: config.RetryConfig{
			MaxRetries:  retries,
			BaseBackoff: config.Duration{Duration: time.Millisecond},
			MaxBackoff:  config.Duration{Duration: 2 * time.Millisecond},
		},
	}
}

func routerWith(t *testing.T, pc config.ProxyConfig, routes ...config.Route) *Router {
	t.Helper()
	r, err := NewRouter(routes, pc, nil, nil)
	require.NoError(t, err)
	t.Cleanup(r.Close)
	return r
}

func TestGRPC_EachCallIsLoadBalanced(t *testing.T) {
	checkLeaks(t)
	a := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("a", nil)})
	b := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("b", nil)})
	cc := startGRPCGateway(t, newGRPCRouter(t, grpcRoute(a.target(), b.target())))

	seen := map[string]int{}
	for i := 0; i < 10; i++ {
		out, err := unary(testCtx(t), cc, "/test.Echo/Who", []byte("x"))
		require.NoError(t, err)
		seen[string(out)]++
	}
	assert.Equal(t, map[string]int{"a": 5, "b": 5}, seen, "round robin, one pick per call")
}

func TestGRPC_StreamStaysOnItsBackend(t *testing.T) {
	checkLeaks(t)
	a := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("a", nil)})
	b := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("b", nil)})
	cc := startGRPCGateway(t, newGRPCRouter(t, grpcRoute(a.target(), b.target())))

	used := map[string]bool{}
	for i := 0; i < 4; i++ {
		s, err := cc.NewStream(testCtx(t), bidiDesc, "/test.Echo/Who")
		require.NoError(t, err)
		var first string
		for j := 0; j < 10; j++ {
			sendMsg(t, s, "x")
			var out []byte
			require.NoError(t, s.RecvMsg(&out))
			if j == 0 {
				first = string(out)
			}
			assert.Equal(t, first, string(out), "every message of a stream goes to the same backend")
		}
		require.NoError(t, s.CloseSend())
		_, err = recvAll(s)
		require.NoError(t, err)
		used[first] = true
	}
	assert.Len(t, used, 2, "streams themselves are spread over the backends")
}

func TestGRPC_NoHealthyBackendIsUnavailable(t *testing.T) {
	checkLeaks(t)
	var calls atomic.Int32
	a := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("a", &calls)})
	b := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("b", &calls)})
	router := newGRPCRouter(t, grpcRoute(a.target(), b.target()))
	for _, be := range router.routes[0].pool.Backends() {
		be.SetDisabled(true)
	}
	cc := startGRPCGateway(t, router)

	_, err := unary(testCtx(t), cc, "/test.Echo/Who", []byte("x"))
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Equal(t, "no healthy backend available", status.Convert(err).Message())
	assert.Zero(t, calls.Load())
}

func breakerRoute(target string, threshold int) config.Route {
	rt := grpcRoute(target)
	rt.CircuitBreaker = config.RouteCircuitBreaker{FailureThreshold: threshold, OpenDuration: config.Duration{Duration: time.Minute}}
	return rt
}

func TestGRPC_OpenCircuitIsUnavailable(t *testing.T) {
	checkLeaks(t)
	var calls atomic.Int32
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Fail": failing(codes.Unavailable, &calls)})
	cc := startGRPCGateway(t, routerWith(t, proxyConfig(0, 5*time.Second), breakerRoute(be.target(), 2)))
	ctx := testCtx(t)

	for i := 0; i < 2; i++ {
		_, err := unary(ctx, cc, "/test.Echo/Fail", []byte("x"))
		assert.Equal(t, codes.Unavailable, status.Code(err))
		assert.Equal(t, "backend says Unavailable", status.Convert(err).Message(), "the backend's own status")
	}
	_, err := unary(ctx, cc, "/test.Echo/Fail", []byte("x"))
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Contains(t, status.Convert(err).Message(), "circuit breaker open")
	assert.Equal(t, int32(2), calls.Load(), "an open circuit fails fast, without the backend")
}

// The breaker counts calls that failed — not long streams, client
// cancellations, or application errors.
func TestGRPC_CircuitCountsFailedCallsNotLongStreams(t *testing.T) {
	checkLeaks(t)
	var internal atomic.Int32
	be := startGRPCBackend(t, map[string]grpcHandler{
		"/test.Echo/Bidi":     echoHandler,
		"/test.Echo/NotFound": func(grpc.ServerStream) error { return status.Error(codes.NotFound, "nope") },
		"/test.Echo/Internal": failing(codes.Internal, &internal),
	})
	// proxy.timeout is short: it must not cut a gRPC stream off.
	cc := startGRPCGateway(t, routerWith(t, proxyConfig(0, 50*time.Millisecond), breakerRoute(be.target(), 1)))
	ctx := testCtx(t)

	long := openStream(t, ctx, cc, "/test.Echo/Bidi")
	time.Sleep(200 * time.Millisecond)
	sendMsg(t, long, "still here")
	var out []byte
	require.NoError(t, long.RecvMsg(&out), "a stream outlives proxy.timeout")
	require.NoError(t, long.CloseSend())
	_, err := recvAll(long)
	require.NoError(t, err)

	cctx, cancel := context.WithCancel(ctx)
	openStream(t, cctx, cc, "/test.Echo/Bidi")
	cancel()

	_, err = unary(ctx, cc, "/test.Echo/NotFound", []byte("x"))
	assert.Equal(t, codes.NotFound, status.Code(err))

	_, err = unary(ctx, cc, "/test.Echo/Bidi", []byte("x"))
	require.NoError(t, err, "nothing so far tripped the breaker")

	_, err = unary(ctx, cc, "/test.Echo/Internal", []byte("x"))
	assert.Equal(t, codes.Internal, status.Code(err))
	_, err = unary(ctx, cc, "/test.Echo/Bidi", []byte("x"))
	assert.Contains(t, status.Convert(err).Message(), "circuit breaker open", "a failed call does")
}

// retryRoute is a two-backend route, the first of which round robin
// picks first.
func retryRoute(retry bool, targets ...string) config.Route {
	rt := grpcRoute(targets...)
	rt.GRPC.Methods = []config.GRPCMethod{{Service: "test.Echo", RetryOnUnavailable: retry}}
	rt.CircuitBreaker = config.RouteCircuitBreaker{Enabled: new(bool)}
	return rt
}

func TestGRPC_RetriesUnaryCallsOnUnavailableWhenEnabled(t *testing.T) {
	checkLeaks(t)
	var down, up atomic.Int32
	bad := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": failing(codes.Unavailable, &down)})
	good := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("good", &up)})
	cc := startGRPCGateway(t, routerWith(t, proxyConfig(1, 5*time.Second), retryRoute(true, bad.target(), good.target())))

	for i := 0; i < 6; i++ {
		out, err := unary(testCtx(t), cc, "/test.Echo/Who", []byte("x"))
		require.NoError(t, err, "call %d", i)
		assert.Equal(t, "good", string(out))
	}
	assert.Positive(t, down.Load(), "some first attempts went to the failing backend")
	assert.Equal(t, int32(6), up.Load())
}

func TestGRPC_NoRetriesWithoutRetryOnUnavailable(t *testing.T) {
	checkLeaks(t)
	var down, up atomic.Int32
	bad := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": failing(codes.Unavailable, &down)})
	good := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("good", &up)})
	cc := startGRPCGateway(t, routerWith(t, proxyConfig(3, 5*time.Second), retryRoute(false, bad.target(), good.target())))

	failed := 0
	for i := 0; i < 6; i++ {
		if _, err := unary(testCtx(t), cc, "/test.Echo/Who", []byte("x")); status.Code(err) == codes.Unavailable {
			failed++
		}
	}
	assert.Equal(t, 3, failed, "proxy.retry alone never retries gRPC calls")
	assert.Equal(t, int32(6), down.Load()+up.Load(), "one attempt per call")
}

func TestGRPC_StreamsAreNeverRetried(t *testing.T) {
	checkLeaks(t)
	var down, up atomic.Int32
	bad := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": failing(codes.Unavailable, &down)})
	good := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("good", &up)})
	cc := startGRPCGateway(t, routerWith(t, proxyConfig(3, 5*time.Second), retryRoute(true, bad.target(), good.target())))

	failed := 0
	for i := 0; i < 4; i++ {
		s, err := cc.NewStream(testCtx(t), clientStreamDesc, "/test.Echo/Who")
		require.NoError(t, err)
		_ = s.SendMsg(&[]byte{'1'})
		_ = s.SendMsg(&[]byte{'2'}) // a second message: not unary
		_ = s.CloseSend()
		if _, err := recvAll(s); status.Code(err) == codes.Unavailable {
			failed++
		}
	}
	assert.Equal(t, 2, failed, "a streaming call gets one attempt")
	assert.Equal(t, int32(4), down.Load()+up.Load())
}

func TestGRPC_NoRetryAfterAResponseOrForOtherCodes(t *testing.T) {
	checkLeaks(t)
	var calls atomic.Int32
	be := startGRPCBackend(t, map[string]grpcHandler{
		"/test.Echo/Partial": func(s grpc.ServerStream) error {
			calls.Add(1)
			var in []byte
			_ = s.RecvMsg(&in)
			out := []byte("part")
			_ = s.SendMsg(&out)
			return status.Error(codes.Unavailable, "went away mid-answer")
		},
		"/test.Echo/Internal": failing(codes.Internal, &calls),
	})
	cc := startGRPCGateway(t, routerWith(t, proxyConfig(3, 5*time.Second), retryRoute(true, be.target(), be.target())))
	ctx := testCtx(t)

	s, err := cc.NewStream(ctx, serverStreamDesc, "/test.Echo/Partial")
	require.NoError(t, err)
	sendMsg(t, s, "x")
	require.NoError(t, s.CloseSend())
	got, err := recvAll(s)
	assert.Equal(t, []string{"part"}, got)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Equal(t, int32(1), calls.Load(), "the backend had answered: not retried")

	_, err = unary(ctx, cc, "/test.Echo/Internal", []byte("x"))
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Equal(t, int32(2), calls.Load(), "only UNAVAILABLE is retried")
}

func TestGRPC_BackendRemovedByReloadDrains(t *testing.T) {
	checkLeaks(t)
	a := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("a", nil)})
	b := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("b", nil)})
	oldRoute := grpcRoute(a.target())
	oldRoute.DrainTimeout = config.Duration{Duration: 300 * time.Millisecond}
	old := newGRPCRouter(t, oldRoute)

	var live atomic.Pointer[Router]
	live.Store(old)
	cc := startGRPCGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { live.Load().ServeHTTP(w, r) }))
	ctx := testCtx(t)
	s := openStream(t, ctx, cc, "/test.Echo/Who")

	next, err := NewRouter([]config.Route{grpcRoute(b.target())}, config.ProxyConfig{}, nil, nil, WithPrevious(old))
	require.NoError(t, err)
	t.Cleanup(next.Close)
	next.Activate()
	live.Store(next)
	start := time.Now()
	old.Retire(next)

	out, err := unary(ctx, cc, "/test.Echo/Who", []byte("x"))
	require.NoError(t, err)
	assert.Equal(t, "b", string(out), "new calls go to the new backend")

	sendMsg(t, s, "x")
	var msg []byte
	require.NoError(t, s.RecvMsg(&msg), "the stream goes on while its backend drains")
	assert.Equal(t, "a", string(msg))
	_, err = recvAll(s)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.GreaterOrEqual(t, time.Since(start), 250*time.Millisecond, "after drain_timeout")
}
