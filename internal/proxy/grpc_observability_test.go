package proxy

import (
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"gatekeeper/internal/config"
	"gatekeeper/internal/fault"
	"gatekeeper/internal/grpcwire"
	"gatekeeper/internal/metrics"
)

func TestGRPC_Metrics(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{
		"/test.Echo/Bidi":     echoHandler,
		"/test.Echo/NotFound": func(grpc.ServerStream) error { return status.Error(codes.NotFound, "nope") },
	})
	m := metrics.New()
	r, err := NewRouter([]config.Route{grpcRoute(be.target())}, config.ProxyConfig{}, m, nil)
	require.NoError(t, err)
	t.Cleanup(r.Close)
	cc := startGRPCGateway(t, r)
	ctx := testCtx(t)

	_, err = unary(ctx, cc, "/test.Echo/Bidi", []byte("hello"))
	require.NoError(t, err)
	_, err = unary(ctx, cc, "/test.Echo/NotFound", []byte("x"))
	require.Equal(t, codes.NotFound, status.Code(err))

	s := openStream(t, ctx, cc, "/test.Echo/Bidi")
	assert.Equal(t, 1.0, testutil.ToFloat64(m.GRPCActiveStreams.WithLabelValues("/", "test.Echo", "Bidi")), "an open stream is active")
	sendMsg(t, s, "two")
	var out []byte
	require.NoError(t, s.RecvMsg(&out))
	require.NoError(t, s.CloseSend())
	_, err = recvAll(s)
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		return testutil.ToFloat64(m.GRPCActiveStreams.WithLabelValues("/", "test.Echo", "Bidi")) == 0
	}, time.Second, 5*time.Millisecond, "a finished stream is no longer active")
	assert.Equal(t, 2.0, testutil.ToFloat64(m.GRPCRequests.WithLabelValues("/", "test.Echo", "Bidi", "OK")))
	assert.Equal(t, 1.0, testutil.ToFloat64(m.GRPCRequests.WithLabelValues("/", "test.Echo", "NotFound", "NOT_FOUND")))
	// "hello", then "hello" and "two" on the stream.
	assert.Equal(t, 3.0, testutil.ToFloat64(m.GRPCMessagesReceived.WithLabelValues("/", "test.Echo", "Bidi")))
	assert.Equal(t, 3.0, testutil.ToFloat64(m.GRPCMessagesSent.WithLabelValues("/", "test.Echo", "Bidi")))
	assert.Equal(t, float64(3*grpcwire.PrefixLen+len("hello")*2+len("two")),
		testutil.ToFloat64(m.GRPCBytes.WithLabelValues("/", "test.Echo", "Bidi", "received")))
	assert.Equal(t, float64(3*grpcwire.PrefixLen+len("echo:hello")*2+len("echo:two")),
		testutil.ToFloat64(m.GRPCBytes.WithLabelValues("/", "test.Echo", "Bidi", "sent")))
	assert.Equal(t, 2, testutil.CollectAndCount(m.GRPCDuration), "one latency series per method")
}

func TestGRPC_MetricLabelsAreBounded(t *testing.T) {
	checkLeaks(t)
	m := metrics.New()
	r, err := NewRouter([]config.Route{grpcRoute(namedBackend(t, "any"))}, config.ProxyConfig{}, m, nil)
	require.NoError(t, err)
	t.Cleanup(r.Close)
	cc := startGRPCGateway(t, r)
	ctx := testCtx(t)
	for i := 0; i < MaxMethodLabels+5; i++ {
		_, err := unary(ctx, cc, "/test.Many/M"+strconv.Itoa(i), []byte("x"))
		require.NoError(t, err)
	}
	assert.Equal(t, 5.0, testutil.ToFloat64(m.GRPCRequests.WithLabelValues("/", "_other", "_other", "OK")),
		"methods past the bound share one series")
	assert.Equal(t, MaxMethodLabels+1, testutil.CollectAndCount(m.GRPCRequests))
}

func TestGRPC_BackendViewCountsStatuses(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{
		"/test.Echo/Bidi":     echoHandler,
		"/test.Echo/NotFound": func(grpc.ServerStream) error { return status.Error(codes.NotFound, "nope") },
	})
	r := newGRPCRouter(t, grpcRoute(be.target()))
	cc := startGRPCGateway(t, r)
	backend := r.routes[0].pool.Backends()[0]
	_, _, ok := backend.GRPCStatus()
	assert.False(t, ok, "no gRPC call yet")

	for i := 0; i < 2; i++ {
		_, err := unary(testCtx(t), cc, "/test.Echo/Bidi", []byte("x"))
		require.NoError(t, err)
	}
	_, err := unary(testCtx(t), cc, "/test.Echo/NotFound", []byte("x"))
	require.Error(t, err)

	require.Eventually(t, func() bool { calls, _, _ := backend.GRPCStatus(); return calls["NOT_FOUND"] == 1 }, time.Second, 5*time.Millisecond)
	calls, last, ok := backend.GRPCStatus()
	require.True(t, ok)
	assert.Equal(t, map[string]int64{"OK": 2, "NOT_FOUND": 1}, calls)
	assert.Equal(t, "NOT_FOUND", last)
}

// faultedGRPC is a gRPC route to target with fault rule f.
func faultedGRPC(target string, f config.RouteFaultConfig) config.Route {
	rt := grpcRoute(target)
	f.Enabled = true
	rt.FaultInjection = &f
	return rt
}

func TestGRPC_FaultInjection(t *testing.T) {
	checkLeaks(t)
	var calls atomic.Int32
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("backend", &calls)})

	t.Run("abort", func(t *testing.T) {
		m := metrics.New()
		r := faultRouter(t, []config.Route{faultedGRPC(be.target(), config.RouteFaultConfig{
			Abort: &config.FaultAbort{Percentage: 100, Status: 503},
		})}, config.ProxyConfig{}, m, nil)
		cc := startGRPCGateway(t, r)
		before := calls.Load()
		_, err := unary(testCtx(t), cc, "/test.Echo/Who", []byte("x"))
		assert.Equal(t, codes.Unavailable, status.Code(err), "an abort's HTTP status maps to a gRPC code")
		assert.Contains(t, status.Convert(err).Message(), "fault injected")
		assert.Equal(t, before, calls.Load(), "the backend was never called")
		assert.Equal(t, 1.0, testutil.ToFloat64(m.FaultsInjected.WithLabelValues("/", fault.TypeAbort)))
	})
	t.Run("delay", func(t *testing.T) {
		r := faultRouter(t, []config.Route{faultedGRPC(be.target(), config.RouteFaultConfig{
			Delay: &config.FaultDelay{Percentage: 100, Fixed: config.Duration{Duration: 150 * time.Millisecond}},
		})}, config.ProxyConfig{}, nil, nil)
		cc := startGRPCGateway(t, r)
		start := time.Now()
		out, err := unary(testCtx(t), cc, "/test.Echo/Who", []byte("x"))
		require.NoError(t, err, "a delay alone still reaches the backend")
		assert.Equal(t, "backend", string(out))
		assert.GreaterOrEqual(t, time.Since(start), 150*time.Millisecond)
	})
	t.Run("reset", func(t *testing.T) {
		r := faultRouter(t, []config.Route{faultedGRPC(be.target(), config.RouteFaultConfig{
			ConnectionReset: &config.FaultReset{Percentage: 100},
		})}, config.ProxyConfig{}, nil, nil)
		cc := startGRPCGateway(t, r)
		_, err := unary(testCtx(t), cc, "/test.Echo/Who", []byte("x"))
		assert.Contains(t, []codes.Code{codes.Internal, codes.Unavailable, codes.Canceled}, status.Code(err),
			"the stream is reset instead of answered: %v", err)
	})
	t.Run("not counted as a backend failure", func(t *testing.T) {
		rt := faultedGRPC(be.target(), config.RouteFaultConfig{
			Abort:                 &config.FaultAbort{Percentage: 100, Status: 503},
			CountAsBackendFailure: new(bool),
		})
		rt.CircuitBreaker = config.RouteCircuitBreaker{FailureThreshold: 1, OpenDuration: config.Duration{Duration: time.Minute}}
		r := faultRouter(t, []config.Route{rt}, config.ProxyConfig{}, nil, nil)
		cc := startGRPCGateway(t, r)
		for i := 0; i < 3; i++ {
			_, err := unary(testCtx(t), cc, "/test.Echo/Who", []byte("x"))
			assert.Equal(t, codes.Unavailable, status.Code(err))
			assert.NotContains(t, status.Convert(err).Message(), "circuit breaker", "the breaker never heard of it")
		}
	})
}

func TestGRPC_TrafficSplit(t *testing.T) {
	checkLeaks(t)
	stable := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": nameEcho("stable", nil)})
	canary := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Who": func(grpc.ServerStream) error {
		return status.Error(codes.Unavailable, "canary is broken")
	}})
	rt := config.Route{
		PathPrefix: "/",
		GRPC:       &config.RouteGRPC{Enabled: true, BackendH2C: true},
		TrafficSplit: &config.TrafficSplitConfig{
			Variants: []config.VariantConfig{
				{Name: "stable", Weight: 100, Target: stable.target()},
				{Name: "canary", Weight: 0, Target: canary.target()},
			},
			Baseline: "stable",
			Rules:    []config.SplitRule{{Variant: "canary", Match: config.SplitMatch{Header: &config.ValueMatch{Name: "x-lane", Value: "canary"}}}},
		},
	}
	m := metrics.New()
	r, err := NewRouter([]config.Route{rt}, config.ProxyConfig{}, m, nil)
	require.NoError(t, err)
	t.Cleanup(r.Close)
	cc := startGRPCGateway(t, r)
	ctx := testCtx(t)

	out, err := unary(ctx, cc, "/test.Echo/Who", []byte("x"))
	require.NoError(t, err)
	assert.Equal(t, "stable", string(out))

	_, err = unary(metadata.AppendToOutgoingContext(ctx, "x-lane", "canary"), cc, "/test.Echo/Who", []byte("x"))
	assert.Equal(t, codes.Unavailable, status.Code(err), "metadata picks the variant")

	assert.Equal(t, 1.0, testutil.ToFloat64(m.VariantRequests.WithLabelValues("/", "canary")))
	assert.Equal(t, 1.0, testutil.ToFloat64(m.VariantErrors.WithLabelValues("/", "canary")),
		"a failed call counts against its variant, though it's HTTP 200")
	assert.Equal(t, 0.0, testutil.ToFloat64(m.VariantErrors.WithLabelValues("/", "stable")))
}
