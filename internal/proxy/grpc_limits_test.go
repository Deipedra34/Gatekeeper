package proxy

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"gatekeeper/internal/config"
)

func TestGRPC_MaxMessageBytesFromTheClient(t *testing.T) {
	checkLeaks(t)
	var received atomic.Int32
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Bidi": func(s grpc.ServerStream) error {
		for {
			var in []byte
			if err := s.RecvMsg(&in); err != nil {
				return nil
			}
			received.Add(1)
			out := append([]byte("echo:"), in...)
			if err := s.SendMsg(&out); err != nil {
				return err
			}
		}
	}})
	rt := grpcRoute(be.target())
	rt.GRPC.MaxMessageBytes = 1024
	cc := startGRPCGateway(t, newGRPCRouter(t, rt))

	s, err := cc.NewStream(testCtx(t), bidiDesc, "/test.Echo/Bidi")
	require.NoError(t, err)
	sendMsg(t, s, "small")
	var out []byte
	require.NoError(t, s.RecvMsg(&out))
	big := bytes.Repeat([]byte("x"), 1025)
	_ = s.SendMsg(&big)
	_, err = recvAll(s)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
	assert.Contains(t, status.Convert(err).Message(), "larger than the gateway allows")
	assert.Equal(t, int32(1), received.Load(), "the oversized message never reached the backend")
}

func TestGRPC_MaxMessageBytesFromTheBackend(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Big": func(s grpc.ServerStream) error {
		var in []byte
		_ = s.RecvMsg(&in)
		out := bytes.Repeat([]byte("x"), 4096)
		return s.SendMsg(&out)
	}})
	rt := grpcRoute(be.target())
	rt.GRPC.MaxMessageBytes = 1024
	cc := startGRPCGateway(t, newGRPCRouter(t, rt))
	_, err := unary(testCtx(t), cc, "/test.Echo/Big", []byte("x"))
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
}

// openStream starts a bidi call and waits until the backend has it.
func openStream(t *testing.T, ctx context.Context, cc *grpc.ClientConn, method string) grpc.ClientStream {
	t.Helper()
	s, err := cc.NewStream(ctx, bidiDesc, method)
	require.NoError(t, err)
	sendMsg(t, s, "hello")
	var out []byte
	require.NoError(t, s.RecvMsg(&out))
	return s
}

func TestGRPC_ConcurrentStreamLimitPerRoute(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Bidi": echoHandler})
	rt := grpcRoute(be.target())
	rt.GRPC.MaxConcurrentStreams = 2
	cc := startGRPCGateway(t, newGRPCRouter(t, rt))
	ctx := testCtx(t)

	a := openStream(t, metadata.AppendToOutgoingContext(ctx, "x-forwarded-for", "10.0.0.1"), cc, "/test.Echo/Bidi")
	openStream(t, metadata.AppendToOutgoingContext(ctx, "x-forwarded-for", "10.0.0.2"), cc, "/test.Echo/Bidi")
	_, err := unary(metadata.AppendToOutgoingContext(ctx, "x-forwarded-for", "10.0.0.3"), cc, "/test.Echo/Bidi", []byte("x"))
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "a unary call is a stream too")
	assert.Contains(t, status.Convert(err).Message(), "route")

	require.NoError(t, a.CloseSend())
	_, err = recvAll(a)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		_, err := unary(ctx, cc, "/test.Echo/Bidi", []byte("x"))
		return err == nil
	}, 2*time.Second, 10*time.Millisecond, "a finished stream frees its slot")
}

func TestGRPC_ConcurrentStreamLimitPerClient(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Bidi": echoHandler})
	rt := grpcRoute(be.target())
	rt.GRPC.MaxConcurrentStreamsPerClient = 1
	cc := startGRPCGateway(t, newGRPCRouter(t, rt))
	ctx := testCtx(t)
	alice := metadata.AppendToOutgoingContext(ctx, "x-forwarded-for", "10.0.0.1")
	bob := metadata.AppendToOutgoingContext(ctx, "x-forwarded-for", "10.0.0.2")

	openStream(t, alice, cc, "/test.Echo/Bidi")
	_, err := unary(alice, cc, "/test.Echo/Bidi", []byte("x"))
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
	assert.Contains(t, status.Convert(err).Message(), "client")
	_, err = unary(bob, cc, "/test.Echo/Bidi", []byte("x"))
	assert.NoError(t, err, "other clients are not affected")
}

func TestGRPC_StreamIdleTimeout(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Bidi": echoHandler})
	rt := grpcRoute(be.target())
	rt.GRPC.StreamIdleTimeout = config.Duration{Duration: 200 * time.Millisecond}
	cc := startGRPCGateway(t, newGRPCRouter(t, rt))

	s := openStream(t, testCtx(t), cc, "/test.Echo/Bidi")
	// Activity keeps the stream alive past the idle timeout.
	for i := 0; i < 5; i++ {
		time.Sleep(80 * time.Millisecond)
		sendMsg(t, s, "tick")
		var out []byte
		require.NoError(t, s.RecvMsg(&out), "active streams are not idle")
	}
	start := time.Now()
	_, err := recvAll(s)
	assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
	assert.Contains(t, status.Convert(err).Message(), "stream_idle_timeout")
	assert.Less(t, time.Since(start), time.Second)
}

func TestGRPC_MaxStreamDuration(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Bidi": echoHandler})
	rt := grpcRoute(be.target())
	rt.GRPC.MaxStreamDuration = config.Duration{Duration: 300 * time.Millisecond}
	cc := startGRPCGateway(t, newGRPCRouter(t, rt))

	start := time.Now()
	s := openStream(t, testCtx(t), cc, "/test.Echo/Bidi")
	var err error
	for err == nil && time.Since(start) < 3*time.Second {
		time.Sleep(50 * time.Millisecond)
		b := []byte("tick")
		if err = s.SendMsg(&b); err == nil {
			var out []byte
			err = s.RecvMsg(&out)
		}
	}
	if status.Code(err) == codes.Unknown || err == nil {
		_, err = recvAll(s)
	}
	assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
	assert.Contains(t, status.Convert(err).Message(), "max_stream_duration")
	assert.Less(t, time.Since(start), time.Second, "even a busy stream ends at max_stream_duration")
}

func TestGRPC_StreamMessageRate(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Bidi": echoHandler})
	rt := grpcRoute(be.target())
	rt.GRPC.StreamMessageRate = &config.MessageRate{MessagesPerSecond: 1, Burst: 3}
	cc := startGRPCGateway(t, newGRPCRouter(t, rt))

	s, err := cc.NewStream(testCtx(t), bidiDesc, "/test.Echo/Bidi")
	require.NoError(t, err)
	for i := 0; i < 3; i++ {
		sendMsg(t, s, "x")
		var out []byte
		require.NoError(t, s.RecvMsg(&out), "within the burst")
	}
	_ = s.SendMsg(&[]byte{'x'})
	_, err = recvAll(s)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
	assert.Contains(t, status.Convert(err).Message(), "message rate exceeded")
}

func TestGRPC_ShutdownDrainsThenEndsStreams(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Bidi": echoHandler})
	hub := NewGRPCHub()
	r, err := NewRouter([]config.Route{grpcRoute(be.target())}, config.ProxyConfig{}, nil, nil, WithGRPCHub(hub))
	require.NoError(t, err)
	t.Cleanup(r.Close)
	cc := startGRPCGateway(t, r)
	ctx := testCtx(t)

	finishing := openStream(t, ctx, cc, "/test.Echo/Bidi")
	lingering := openStream(t, ctx, cc, "/test.Echo/Bidi")
	require.Equal(t, 2, hub.Active())

	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- hub.Shutdown(ctx, 300*time.Millisecond) }()

	// A stream that finishes during the drain finishes normally.
	sendMsg(t, finishing, "last")
	var out []byte
	require.NoError(t, finishing.RecvMsg(&out))
	require.NoError(t, finishing.CloseSend())
	_, err = recvAll(finishing)
	require.NoError(t, err)

	// One still open when the drain ends is ended with UNAVAILABLE.
	_, err = recvAll(lingering)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Contains(t, status.Convert(err).Message(), "shutting down")
	assert.GreaterOrEqual(t, time.Since(start), 250*time.Millisecond, "it had the drain timeout to finish")
	require.NoError(t, <-done)
	assert.Zero(t, hub.Active())

	_, err = unary(ctx, cc, "/test.Echo/Bidi", []byte("x"))
	assert.Equal(t, codes.Unavailable, status.Code(err), "new calls are refused after shutdown")
}
