package gateway_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.uber.org/goleak"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"gatekeeper/examples/grpc-echo/echo"
	"gatekeeper/internal/config"
	"gatekeeper/internal/gateway"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/ratelimiter/store"
	"gatekeeper/internal/tracing"
)

const grpcKey = "grpc-test-key"

// echoBackend runs the example echo service, with the health service,
// over h2c, and records the metadata of every call it gets.
type echoBackend struct {
	target string
	calls  atomic.Int32
	mu     sync.Mutex
	md     []metadata.MD
}

func newEchoBackend(t *testing.T) *echoBackend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	b := &echoBackend{target: "http://" + ln.Addr().String()}
	record := func(ctx context.Context) {
		b.calls.Add(1)
		md, _ := metadata.FromIncomingContext(ctx)
		b.mu.Lock()
		b.md = append(b.md, md)
		b.mu.Unlock()
	}
	srv := grpc.NewServer(
		grpc.ChainUnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
			record(ctx)
			return h(ctx, req)
		}),
		grpc.ChainStreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			record(ss.Context())
			return h(srv, ss)
		}))
	echo.Register(srv, echo.Server{})
	hs := health.NewServer()
	hs.SetServingStatus(echo.ServiceName, healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(srv, hs)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return b
}

func (b *echoBackend) lastMetadata() metadata.MD {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.md) == 0 {
		return nil
	}
	return b.md[len(b.md)-1]
}

// grpcGatewayYAML is a gateway with API key auth, per-API-key rate
// limiting at burst, a gRPC route for echo.v1.Echo and the health service
// on echoTarget (routeExtra goes under its grpc section), an HTTP route
// for /api on httpTarget, and the given top-level extra.
func grpcGatewayYAML(echoTarget, httpTarget string, burst int, routeExtra, extra string) string {
	return fmt.Sprintf(`
storage:
  backend: memory
rate_limit:
  algorithm: token_bucket
  scope: api_key
  tiers:
    default: {requests_per_second: 0.0001, burst: %d}
auth:
  enabled: true
  api_keys: [%q]
  jwt:
    algorithm: HS256
    secret: %q
routes:
  - target: %q
    grpc:
      enabled: true
      backend_h2c: true
      match:
        - service: echo.v1.Echo
        - service: grpc.health.v1.Health
%s
  - path_prefix: "/api"
    target: %q
metrics:
  enabled: true
  path: /metrics
%s
`, burst, grpcKey, gatewayTestSecret, echoTarget, routeExtra, httpTarget, extra)
}

type grpcHarness struct {
	gw      *gateway.Gateway
	m       *metrics.Metrics
	spans   *tracetest.SpanRecorder
	logs    *syncBuffer
	cc      *grpc.ClientConn
	url     string
	cfgPath string
}

// checkLeaks fails t if it leaves goroutines behind once every cleanup
// (gateway, backends, client) has run. Call it first.
func checkLeaks(t *testing.T) {
	t.Helper()
	ignore := goleak.IgnoreCurrent()
	t.Cleanup(func() { goleak.VerifyNone(t, ignore) })
}

// newGRPCHarness serves a gateway on cfgYAML over h2c, as allow_h2c
// would, and connects a gRPC client to it.
func newGRPCHarness(t *testing.T, cfgYAML string) *grpcHarness {
	t.Helper()
	path := writeConfig(t, t.TempDir(), "config.yaml", cfgYAML)
	cfg, err := config.Load(path)
	require.NoError(t, err)
	st := store.NewMemoryStore()
	t.Cleanup(func() { st.Close() })
	h := &grpcHarness{m: metrics.New(), spans: tracetest.NewSpanRecorder(), logs: &syncBuffer{}, cfgPath: path}
	h.gw, err = gateway.New(cfg, path, st, h.m, log.New(h.logs, "", 0),
		gateway.WithTracingOptions(tracing.WithSpanProcessor(h.spans), tracing.WithStdoutWriter(io.Discard)))
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = h.gw.ShutdownTracing(ctx)
		h.gw.Close()
	})

	srv := httptest.NewUnstartedServer(h.gw)
	var p http.Protocols
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	srv.Config.Protocols = &p
	srv.Start()
	t.Cleanup(srv.Close)
	h.url = srv.URL

	h.cc, err = grpc.NewClient("passthrough:///"+srv.Listener.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.cc.Close() })
	return h
}

func grpcCtx(t *testing.T, kv ...string) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return metadata.AppendToOutgoingContext(ctx, kv...)
}

func withAPIKey(t *testing.T) context.Context { return grpcCtx(t, "x-api-key", grpcKey) }

func (h *grpcHarness) say(ctx context.Context, msg string) (string, error) {
	out := new(wrapperspb.StringValue)
	err := h.cc.Invoke(ctx, echo.SayMethod, wrapperspb.String(msg), out)
	return out.GetValue(), err
}

func newHTTPBackend(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "http")
		_, _ = io.WriteString(w, "http:"+r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestGRPCGateway_EveryCallTypeThroughTheGateway(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	h := newGRPCHarness(t, grpcGatewayYAML(be.target, newHTTPBackend(t).URL, 100, "", ""))
	ctx := withAPIKey(t)

	got, err := h.say(ctx, "hi")
	require.NoError(t, err)
	assert.Equal(t, "echo: hi", got)

	split, err := h.cc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, echo.SplitMethod)
	require.NoError(t, err)
	require.NoError(t, split.SendMsg(wrapperspb.String("one two three")))
	require.NoError(t, split.CloseSend())
	var words []string
	for {
		out := new(wrapperspb.StringValue)
		if err := split.RecvMsg(out); err != nil {
			require.ErrorIs(t, err, io.EOF)
			break
		}
		words = append(words, out.GetValue())
	}
	assert.Equal(t, []string{"one", "two", "three"}, words)

	chat, err := h.cc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, echo.ChatMethod)
	require.NoError(t, err)
	for _, m := range []string{"a", "b", "c"} {
		require.NoError(t, chat.SendMsg(wrapperspb.String(m)))
		out := new(wrapperspb.StringValue)
		require.NoError(t, chat.RecvMsg(out))
		assert.Equal(t, "echo: "+m, out.GetValue())
	}
	require.NoError(t, chat.CloseSend())
	assert.ErrorIs(t, chat.RecvMsg(new(wrapperspb.StringValue)), io.EOF)

	resp, err := healthpb.NewHealthClient(h.cc).Check(ctx, &healthpb.HealthCheckRequest{Service: echo.ServiceName})
	require.NoError(t, err)
	assert.Equal(t, healthpb.HealthCheckResponse_SERVING, resp.GetStatus())
}

func TestGRPCGateway_APIKeyFromMetadata(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	h := newGRPCHarness(t, grpcGatewayYAML(be.target, newHTTPBackend(t).URL, 100, "", ""))

	_, err := h.say(grpcCtx(t), "hi")
	assert.Equal(t, codes.Unauthenticated, status.Code(err), "no key")
	_, err = h.say(grpcCtx(t, "x-api-key", "wrong"), "hi")
	assert.Equal(t, codes.Unauthenticated, status.Code(err), "wrong key")
	assert.Zero(t, be.calls.Load(), "refused calls never reach the backend")

	_, err = h.say(withAPIKey(t), "hi")
	require.NoError(t, err)
}

func TestGRPCGateway_JWTFromAuthorizationMetadata(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	// The route is api_key by default; make it JWT for this test.
	cfg := strings.Replace(grpcGatewayYAML(be.target, newHTTPBackend(t).URL, 100, "", ""),
		"    grpc:\n      enabled: true", "    auth_mode: jwt\n    grpc:\n      enabled: true", 1)
	h := newGRPCHarness(t, cfg)

	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "alice", "exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString([]byte(gatewayTestSecret))
	require.NoError(t, err)

	got, err := h.say(grpcCtx(t, "authorization", "Bearer "+token), "hi")
	require.NoError(t, err)
	assert.Equal(t, "echo: hi", got)
	assert.Equal(t, []string{"Bearer " + token}, be.lastMetadata().Get("authorization"), "metadata reaches the backend")

	_, err = h.say(grpcCtx(t, "authorization", "Bearer not-a-jwt"), "hi")
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	_, err = h.say(withAPIKey(t), "hi")
	assert.Equal(t, codes.Unauthenticated, status.Code(err), "an API key is no JWT")
}

func TestGRPCGateway_IntrospectedTokenFromAuthorizationMetadata(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	ts := newTokenServer(t)
	t.Setenv(gwSecret, "s3cret")
	h := newGRPCHarness(t, introspectionGatewayYAML(ts.srv.URL, "", fmt.Sprintf(`  - target: %q
    auth_mode: introspection
    grpc:
      enabled: true
      backend_h2c: true
      match: [{service: echo.v1.Echo}]
`, be.target)))

	got, err := h.say(grpcCtx(t, "authorization", "Bearer "+aliceToken), "hi")
	require.NoError(t, err)
	assert.Equal(t, "echo: hi", got)
	assert.Equal(t, []string{"alice"}, be.lastMetadata().Get("x-auth-subject"), "forwarded claims become metadata")

	_, err = h.say(grpcCtx(t, "authorization", "Bearer unknown-token"), "hi")
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestGRPCGateway_RateLimitIsOneTokenPerCall(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	h := newGRPCHarness(t, grpcGatewayYAML(be.target, newHTTPBackend(t).URL, 2, "", ""))
	ctx := withAPIKey(t)

	// A stream costs one token however many messages it carries.
	chat, err := h.cc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, echo.ChatMethod)
	require.NoError(t, err)
	for i := 0; i < 10; i++ {
		require.NoError(t, chat.SendMsg(wrapperspb.String("m")))
		require.NoError(t, chat.RecvMsg(new(wrapperspb.StringValue)))
	}
	require.NoError(t, chat.CloseSend())
	assert.ErrorIs(t, chat.RecvMsg(new(wrapperspb.StringValue)), io.EOF)

	_, err = h.say(ctx, "second call")
	require.NoError(t, err)

	// A refusal is a trailers-only answer: its metadata arrives as
	// trailers.
	var trailer metadata.MD
	out := new(wrapperspb.StringValue)
	err = h.cc.Invoke(ctx, echo.SayMethod, wrapperspb.String("third"), out, grpc.Trailer(&trailer))
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
	assert.NotEmpty(t, trailer.Get("retry-after"), "rate limit headers go out as metadata")
}

func TestGRPCGateway_PerMethodRateLimit(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	h := newGRPCHarness(t, grpcGatewayYAML(be.target, newHTTPBackend(t).URL, 100, `
      methods:
        - method: /echo.v1.Echo/Say
          rate_limit: {requests_per_second: 0.0001, burst: 1}`, ""))
	ctx := withAPIKey(t)

	_, err := h.say(ctx, "first")
	require.NoError(t, err)
	_, err = h.say(ctx, "second")
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "Say has its own, smaller limit")

	resp, err := healthpb.NewHealthClient(h.cc).Check(ctx, &healthpb.HealthCheckRequest{})
	require.NoError(t, err, "other methods keep the tier's limit")
	assert.NotNil(t, resp)
}

func TestGRPCGateway_BlockedAddressIsPermissionDenied(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	h := newGRPCHarness(t, grpcGatewayYAML(be.target, newHTTPBackend(t).URL, 100, "", `
access_control:
  mode: denylist
  deny: ["127.0.0.1", "::1"]
`))
	_, err := h.say(withAPIKey(t), "hi")
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Zero(t, be.calls.Load())
}

func TestGRPCGateway_UnroutedCallIsUnimplemented(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	h := newGRPCHarness(t, grpcGatewayYAML(be.target, newHTTPBackend(t).URL, 100, "", ""))
	err := h.cc.Invoke(withAPIKey(t), "/other.v1.Service/Method", wrapperspb.String("x"), new(wrapperspb.StringValue))
	assert.Equal(t, codes.Unimplemented, status.Code(err))
}

func TestGRPCGateway_UnreachableBackendIsUnavailable(t *testing.T) {
	checkLeaks(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	dead := "http://" + ln.Addr().String()
	ln.Close()
	h := newGRPCHarness(t, grpcGatewayYAML(dead, newHTTPBackend(t).URL, 100, "", ""))
	_, err = h.say(withAPIKey(t), "hi")
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

// Routes without a grpc section, the metrics endpoint, and the health
// endpoints are answered exactly as before, even when a request looks
// like gRPC.
func TestGRPCGateway_NonGRPCTrafficIsUnchanged(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	h := newGRPCHarness(t, grpcGatewayYAML(be.target, newHTTPBackend(t).URL, 100, "", ""))

	req, err := http.NewRequest(http.MethodGet, h.url+"/api/items", nil)
	require.NoError(t, err)
	req.Header.Set("X-API-Key", grpcKey)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "http:/api/items", string(body))
	assert.Equal(t, "http", resp.Header.Get("X-Backend"))

	resp, err = http.Get(h.url + "/api/items")
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "HTTP errors stay HTTP errors")
	assert.NotEqual(t, "application/grpc", resp.Header.Get("Content-Type"))

	var cp http.Protocols
	cp.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: &cp}
	t.Cleanup(tr.CloseIdleConnections)
	h2c := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	for _, path := range []string{"/metrics", "/health", "/healthz"} {
		req, err := http.NewRequest(http.MethodPost, h.url+path, strings.NewReader(""))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/grpc")
		resp, err := h2c.Do(req)
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		assert.Empty(t, resp.Header.Get("Grpc-Status"), "%s is never handled as gRPC", path)
	}
}

func TestGRPCGateway_TracesRPCAttributes(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	h := newGRPCHarness(t, grpcGatewayYAML(be.target, newHTTPBackend(t).URL, 100, "", tracingOn))

	_, err := h.say(withAPIKey(t), "hi")
	require.NoError(t, err)
	_, err = h.say(grpcCtx(t), "no key")
	require.Equal(t, codes.Unauthenticated, status.Code(err))

	spans := spansByName(h.spans)
	var servers []map[string]any
	for _, list := range spans {
		for _, s := range list {
			if s.SpanKind().String() != "server" {
				continue
			}
			attrs := map[string]any{}
			for _, kv := range s.Attributes() {
				attrs[string(kv.Key)] = kv.Value.AsInterface()
			}
			servers = append(servers, attrs)
		}
	}
	require.Len(t, servers, 2)
	for _, a := range servers {
		assert.Equal(t, "grpc", a["rpc.system"])
		assert.Equal(t, "echo.v1.Echo", a["rpc.service"])
		assert.Equal(t, "Say", a["rpc.method"])
	}
	codesSeen := []any{servers[0]["rpc.grpc.status_code"], servers[1]["rpc.grpc.status_code"]}
	assert.ElementsMatch(t, []any{int64(codes.OK), int64(codes.Unauthenticated)}, codesSeen)

	attempt := spans[tracing.SpanBackendAttempt]
	require.Len(t, attempt, 1, "only the call that got through reached a backend")
	tp := be.lastMetadata().Get("traceparent")
	require.Len(t, tp, 1, "the W3C trace context reaches the backend as metadata")
	assert.Contains(t, tp[0], attempt[0].SpanContext().TraceID().String())
}

func TestGRPCGateway_LogsStatusButNoSecrets(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	h := newGRPCHarness(t, grpcGatewayYAML(be.target, newHTTPBackend(t).URL, 100, "", ""))
	const secret = "Bearer very-secret-token-value"

	_, err := h.say(grpcCtx(t, "x-api-key", grpcKey, "authorization", secret, "x-password", "hunter2"), "payload-that-must-not-be-logged")
	require.NoError(t, err)
	_, err = h.say(grpcCtx(t, "x-api-key", "not-the-key"), "hi")
	require.Equal(t, codes.Unauthenticated, status.Code(err))

	require.Eventually(t, func() bool { return strings.Count(h.logs.String(), "/echo.v1.Echo/Say") >= 2 }, time.Second, 5*time.Millisecond)
	logs := h.logs.String()
	assert.Contains(t, logs, "grpc_status=OK")
	assert.Contains(t, logs, "grpc_status=UNAUTHENTICATED")
	for _, s := range []string{grpcKey, "not-the-key", "very-secret-token-value", "hunter2", "payload-that-must-not-be-logged"} {
		assert.NotContains(t, logs, s, "metadata values and payloads are never logged")
	}
}

func TestGRPCGateway_RefusedCallsAreCounted(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	h := newGRPCHarness(t, grpcGatewayYAML(be.target, newHTTPBackend(t).URL, 1, "", ""))
	route := "grpc:echo.v1.Echo,grpc.health.v1.Health"

	_, err := h.say(withAPIKey(t), "ok")
	require.NoError(t, err)
	_, err = h.say(withAPIKey(t), "over the limit")
	require.Equal(t, codes.ResourceExhausted, status.Code(err))
	_, err = h.say(grpcCtx(t), "no key")
	require.Equal(t, codes.Unauthenticated, status.Code(err))

	for code, want := range map[string]float64{"OK": 1, "RESOURCE_EXHAUSTED": 1, "UNAUTHENTICATED": 1} {
		assert.Equal(t, want, testutil.ToFloat64(h.m.GRPCRequests.WithLabelValues(route, "echo.v1.Echo", "Say", code)), code)
	}
	assert.Equal(t, 3, testutil.CollectAndCount(h.m.GRPCRequests))
}

func TestGRPCGateway_ReloadAppliesToNewCallsAndKeepsStreams(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	httpBackend := newHTTPBackend(t).URL
	h := newGRPCHarness(t, grpcGatewayYAML(be.target, httpBackend, 100, `
      methods:
        - method: /echo.v1.Echo/Say
          rate_limit: {requests_per_second: 0.0001, burst: 1}`, ""))
	ctx := withAPIKey(t)

	chat, err := h.cc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, echo.ChatMethod)
	require.NoError(t, err)
	require.NoError(t, chat.SendMsg(wrapperspb.String("before")))
	require.NoError(t, chat.RecvMsg(new(wrapperspb.StringValue)))

	_, err = h.say(ctx, "1")
	require.NoError(t, err)
	_, err = h.say(ctx, "2")
	require.Equal(t, codes.ResourceExhausted, status.Code(err))

	// Reload without the per-method limit.
	require.NoError(t, os.WriteFile(h.cfgPath, []byte(grpcGatewayYAML(be.target, httpBackend, 100, "", "")), 0o644))
	require.NoError(t, h.gw.Reload())
	_, err = h.say(ctx, "3")
	require.NoError(t, err, "the new config applies to new calls")

	require.NoError(t, chat.SendMsg(wrapperspb.String("after")))
	out := new(wrapperspb.StringValue)
	require.NoError(t, chat.RecvMsg(out), "a stream open across the reload goes on")
	assert.Equal(t, "echo: after", out.GetValue())
	require.NoError(t, chat.CloseSend())
	assert.ErrorIs(t, chat.RecvMsg(new(wrapperspb.StringValue)), io.EOF)
}

func TestGRPCGateway_ShutdownEndsStreamsAfterTheDrain(t *testing.T) {
	checkLeaks(t)
	be := newEchoBackend(t)
	h := newGRPCHarness(t, grpcGatewayYAML(be.target, newHTTPBackend(t).URL, 100, "", `
server:
  http2:
    drain_timeout: 200ms
`))
	chat, err := h.cc.NewStream(withAPIKey(t), &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, echo.ChatMethod)
	require.NoError(t, err)
	require.NoError(t, chat.SendMsg(wrapperspb.String("hi")))
	require.NoError(t, chat.RecvMsg(new(wrapperspb.StringValue)))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	require.NoError(t, h.gw.ShutdownGRPC(ctx))
	assert.GreaterOrEqual(t, time.Since(start), 150*time.Millisecond, "streams had the drain timeout")
	err = chat.RecvMsg(new(wrapperspb.StringValue))
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.False(t, errors.Is(err, io.EOF))
}
