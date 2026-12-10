package proxy

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"gatekeeper/internal/config"
)

// checkLeaks fails t if it leaves goroutines behind: checked after every
// other cleanup (the gateway, the backends, the client connection) has
// run, so whatever is still running belongs to a call that never ended.
// Goroutines already running when t started are not t's.
func checkLeaks(t *testing.T) {
	t.Helper()
	ignore := goleak.IgnoreCurrent()
	t.Cleanup(func() { goleak.VerifyNone(t, ignore) })
}

// testCtx is a context for one test's calls, bounded so a hung call
// fails the test instead of the run.
func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// rawCodec passes gRPC messages through as raw bytes, so tests need no
// generated code: a message is a *[]byte.
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) {
	switch m := v.(type) {
	case *[]byte:
		return *m, nil
	case []byte:
		return m, nil
	}
	return nil, fmt.Errorf("rawCodec: unexpected %T", v)
}

func (rawCodec) Unmarshal(data []byte, v any) error {
	p, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("rawCodec: unexpected %T", v)
	}
	*p = append((*p)[:0], data...)
	return nil
}

func (rawCodec) Name() string { return "raw" }

// grpcHandler implements one test method on a backend.
type grpcHandler func(stream grpc.ServerStream) error

// grpcBackend is a gRPC server answering every method with the handler
// registered for it, over h2c.
type grpcBackend struct {
	addr     string
	srv      *grpc.Server
	handlers map[string]grpcHandler
}

func startGRPCBackend(t *testing.T, handlers map[string]grpcHandler, opts ...grpc.ServerOption) *grpcBackend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	b := &grpcBackend{addr: ln.Addr().String(), handlers: handlers}
	opts = append([]grpc.ServerOption{
		grpc.ForceServerCodec(rawCodec{}),
		grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
			method, _ := grpc.MethodFromServerStream(stream)
			h, ok := b.handlers[method]
			if !ok {
				return fmt.Errorf("no test handler for %s", method)
			}
			return h(stream)
		}),
	}, opts...)
	b.srv = grpc.NewServer(opts...)
	go func() { _ = b.srv.Serve(ln) }()
	t.Cleanup(b.srv.Stop)
	return b
}

func (b *grpcBackend) target() string { return "http://" + b.addr }

// grpcRoute is a gRPC route config over targets, reached with h2c.
func grpcRoute(targets ...string) config.Route {
	rt := config.Route{PathPrefix: "/", GRPC: &config.RouteGRPC{Enabled: true, BackendH2C: true}}
	if len(targets) == 1 {
		rt.Target = targets[0]
	} else {
		for _, tg := range targets {
			rt.Backends = append(rt.Backends, config.BackendConfig{Target: tg})
		}
	}
	return rt
}

// startGRPCGateway serves router over h2c and returns a gRPC client
// connection to it.
func startGRPCGateway(t *testing.T, handler http.Handler) *grpc.ClientConn {
	t.Helper()
	ts := httptest.NewUnstartedServer(handler)
	var p http.Protocols
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	ts.Config.Protocols = &p
	ts.Start()
	t.Cleanup(ts.Close)
	cc, err := grpc.NewClient("passthrough:///"+ts.Listener.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(rawCodec{})))
	require.NoError(t, err)
	t.Cleanup(func() { _ = cc.Close() })
	return cc
}

// newGRPCRouter builds a router over routes and closes it at cleanup.
func newGRPCRouter(t *testing.T, routes ...config.Route) *Router {
	t.Helper()
	r, err := NewRouter(routes, config.ProxyConfig{
		Timeout: config.Duration{Duration: 5 * time.Second},
		Retry:   config.RetryConfig{BaseBackoff: config.Duration{Duration: time.Millisecond}, MaxBackoff: config.Duration{Duration: time.Millisecond}},
	}, nil, nil)
	require.NoError(t, err)
	t.Cleanup(r.Close)
	return r
}

// unary invokes method with payload and returns the response payload.
func unary(ctx context.Context, cc *grpc.ClientConn, method string, payload []byte, opts ...grpc.CallOption) ([]byte, error) {
	var out []byte
	err := cc.Invoke(ctx, method, &payload, &out, opts...)
	return out, err
}

// echoHandler answers each message with "echo:" and the message.
func echoHandler(stream grpc.ServerStream) error {
	for {
		var in []byte
		if err := stream.RecvMsg(&in); err != nil {
			return nil
		}
		out := append([]byte("echo:"), in...)
		if err := stream.SendMsg(&out); err != nil {
			return err
		}
	}
}

var bidiDesc = &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}
