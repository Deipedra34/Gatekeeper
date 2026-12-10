package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

var (
	serverStreamDesc = &grpc.StreamDesc{ServerStreams: true}
	clientStreamDesc = &grpc.StreamDesc{ClientStreams: true}
)

// recvAll reads a stream's messages until it ends, and returns them with
// the error it ended with (nil for a clean end).
func recvAll(s grpc.ClientStream) ([]string, error) {
	var out []string
	for {
		var m []byte
		err := s.RecvMsg(&m)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, string(m))
	}
}

func sendMsg(t *testing.T, s grpc.ClientStream, msg string) {
	t.Helper()
	b := []byte(msg)
	require.NoError(t, s.SendMsg(&b))
}

func TestGRPC_UnaryWithMetadataAndTrailers(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Unary": func(s grpc.ServerStream) error {
		md, _ := metadata.FromIncomingContext(s.Context())
		var in []byte
		if err := s.RecvMsg(&in); err != nil {
			return err
		}
		_ = s.SendHeader(metadata.Pairs("x-header", "h1", "x-seen-meta", md.Get("x-meta")[0], "x-seen-bin", string(md.Get("x-blob-bin")[0])))
		s.SetTrailer(metadata.Pairs("x-trailer", "t1", "x-trailer-bin", string([]byte{0, 1, 2})))
		out := append([]byte("echo:"), in...)
		return s.SendMsg(&out)
	}})
	cc := startGRPCGateway(t, newGRPCRouter(t, grpcRoute(be.target())))

	ctx := metadata.AppendToOutgoingContext(testCtx(t), "x-meta", "m1", "x-blob-bin", string([]byte{0xff, 0x00, 0x10}))
	var header, trailer metadata.MD
	out, err := unary(ctx, cc, "/test.Echo/Unary", []byte("hi"), grpc.Header(&header), grpc.Trailer(&trailer))
	require.NoError(t, err)
	assert.Equal(t, "echo:hi", string(out))
	assert.Equal(t, []string{"h1"}, header.Get("x-header"))
	assert.Equal(t, []string{"m1"}, header.Get("x-seen-meta"), "request metadata reaches the backend")
	assert.Equal(t, []string{string([]byte{0xff, 0x00, 0x10})}, header.Get("x-seen-bin"), "binary metadata survives")
	assert.Equal(t, []string{"t1"}, trailer.Get("x-trailer"), "trailers reach the client")
	assert.Equal(t, []string{string([]byte{0, 1, 2})}, trailer.Get("x-trailer-bin"))
}

func TestGRPC_ServerStreaming(t *testing.T) {
	checkLeaks(t)
	next := make(chan struct{})
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Count": func(s grpc.ServerStream) error {
		var in []byte
		if err := s.RecvMsg(&in); err != nil {
			return err
		}
		n, _ := strconv.Atoi(string(in))
		for i := 1; i <= n; i++ {
			out := []byte(strconv.Itoa(i))
			if err := s.SendMsg(&out); err != nil {
				return err
			}
			if i == 1 {
				<-next // the first message must reach the client on its own
			}
		}
		return nil
	}})
	cc := startGRPCGateway(t, newGRPCRouter(t, grpcRoute(be.target())))

	s, err := cc.NewStream(testCtx(t), serverStreamDesc, "/test.Echo/Count")
	require.NoError(t, err)
	sendMsg(t, s, "5")
	require.NoError(t, s.CloseSend())
	var first []byte
	require.NoError(t, s.RecvMsg(&first), "each message is flushed as it arrives")
	assert.Equal(t, "1", string(first))
	close(next)
	rest, err := recvAll(s)
	require.NoError(t, err)
	assert.Equal(t, []string{"2", "3", "4", "5"}, rest)
}

func TestGRPC_ClientStreaming(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Join": func(s grpc.ServerStream) error {
		var parts [][]byte
		for {
			var in []byte
			err := s.RecvMsg(&in)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			parts = append(parts, in)
		}
		out := bytes.Join(parts, []byte("+"))
		return s.SendMsg(&out)
	}})
	cc := startGRPCGateway(t, newGRPCRouter(t, grpcRoute(be.target())))

	s, err := cc.NewStream(testCtx(t), clientStreamDesc, "/test.Echo/Join")
	require.NoError(t, err)
	for _, m := range []string{"a", "b", "c", ""} {
		sendMsg(t, s, m)
	}
	require.NoError(t, s.CloseSend())
	out, err := recvAll(s)
	require.NoError(t, err)
	assert.Equal(t, []string{"a+b+c+"}, out)
}

func TestGRPC_BidiStreaming(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Bidi": echoHandler})
	cc := startGRPCGateway(t, newGRPCRouter(t, grpcRoute(be.target())))

	s, err := cc.NewStream(testCtx(t), bidiDesc, "/test.Echo/Bidi")
	require.NoError(t, err)
	for i := 0; i < 20; i++ {
		msg := "ping " + strconv.Itoa(i)
		sendMsg(t, s, msg)
		var out []byte
		require.NoError(t, s.RecvMsg(&out), "each answer arrives before the next message is sent")
		assert.Equal(t, "echo:"+msg, string(out))
	}
	require.NoError(t, s.CloseSend())
	rest, err := recvAll(s)
	require.NoError(t, err)
	assert.Empty(t, rest)
}

func TestGRPC_LargeMessagesBothWays(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Bidi": echoHandler})
	cc := startGRPCGateway(t, newGRPCRouter(t, grpcRoute(be.target())))

	big := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB
	out, err := unary(testCtx(t), cc, "/test.Echo/Bidi", big)
	require.NoError(t, err)
	assert.Equal(t, append([]byte("echo:"), big...), out)
}

func TestGRPC_StatusAndMessagePassThrough(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{
		"/test.Echo/NotFound": func(s grpc.ServerStream) error {
			_ = s.SendHeader(metadata.Pairs("x-header", "h"))
			return status.Error(codes.NotFound, "no such thing: naïve ü 100%")
		},
		"/test.Echo/Details": func(grpc.ServerStream) error {
			st, err := status.New(codes.InvalidArgument, "bad request").WithDetails(wrapperspb.String("field x"))
			if err != nil {
				return err
			}
			return st.Err()
		},
		"/test.Echo/FailAfterMessages": func(s grpc.ServerStream) error {
			for _, m := range []string{"one", "two"} {
				b := []byte(m)
				if err := s.SendMsg(&b); err != nil {
					return err
				}
			}
			s.SetTrailer(metadata.Pairs("x-why", "quota"))
			return status.Error(codes.ResourceExhausted, "backend quota")
		},
	})
	cc := startGRPCGateway(t, newGRPCRouter(t, grpcRoute(be.target())))
	ctx := testCtx(t)

	var header metadata.MD
	_, err := unary(ctx, cc, "/test.Echo/NotFound", []byte("x"), grpc.Header(&header))
	st := status.Convert(err)
	assert.Equal(t, codes.NotFound, st.Code())
	assert.Equal(t, "no such thing: naïve ü 100%", st.Message())
	assert.Equal(t, []string{"h"}, header.Get("x-header"), "headers of a trailers-only answer")

	_, err = unary(ctx, cc, "/test.Echo/Details", []byte("x"))
	st = status.Convert(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
	require.Len(t, st.Details(), 1, "grpc-status-details-bin passes through")
	assert.Equal(t, "field x", st.Details()[0].(*wrapperspb.StringValue).GetValue())

	s, err := cc.NewStream(ctx, serverStreamDesc, "/test.Echo/FailAfterMessages")
	require.NoError(t, err)
	sendMsg(t, s, "go")
	require.NoError(t, s.CloseSend())
	got, err := recvAll(s)
	assert.Equal(t, []string{"one", "two"}, got)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
	assert.Equal(t, "backend quota", status.Convert(err).Message())
	assert.Equal(t, []string{"quota"}, s.Trailer().Get("x-why"))
}

func TestGRPC_DeadlinePropagatesToTheBackend(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Slow": func(s grpc.ServerStream) error {
		dl, ok := s.Context().Deadline()
		if !ok {
			return status.Error(codes.FailedPrecondition, "no deadline reached the backend")
		}
		_ = s.SendHeader(metadata.Pairs("x-left", strconv.FormatInt(int64(time.Until(dl)), 10)))
		<-s.Context().Done()
		return s.Context().Err()
	}})
	cc := startGRPCGateway(t, newGRPCRouter(t, grpcRoute(be.target())))

	ctx, cancel := context.WithTimeout(testCtx(t), 400*time.Millisecond)
	defer cancel()
	var header metadata.MD
	start := time.Now()
	_, err := unary(ctx, cc, "/test.Echo/Slow", []byte("x"), grpc.Header(&header))
	elapsed := time.Since(start)
	assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
	assert.Less(t, elapsed, 2*time.Second)
	require.Len(t, header.Get("x-left"), 1)
	left, _ := strconv.ParseInt(header.Get("x-left")[0], 10, 64)
	assert.InDelta(t, float64(400*time.Millisecond), float64(left), float64(150*time.Millisecond),
		"the backend gets what is left of the client's deadline")
}

func TestGRPC_ClientCancellationReachesTheBackend(t *testing.T) {
	checkLeaks(t)
	backendSaw := make(chan error, 1)
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Wait": func(s grpc.ServerStream) error {
		var in []byte
		_ = s.RecvMsg(&in)
		<-s.Context().Done()
		backendSaw <- s.Context().Err()
		return nil
	}})
	cc := startGRPCGateway(t, newGRPCRouter(t, grpcRoute(be.target())))

	ctx, cancel := context.WithCancel(testCtx(t))
	s, err := cc.NewStream(ctx, bidiDesc, "/test.Echo/Wait")
	require.NoError(t, err)
	sendMsg(t, s, "x")
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-backendSaw:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("the backend never saw the client cancel")
	}
	_, err = recvAll(s)
	assert.Equal(t, codes.Canceled, status.Code(err))
}

func TestGRPC_BackendCancellationReachesTheClient(t *testing.T) {
	checkLeaks(t)
	be := startGRPCBackend(t, map[string]grpcHandler{
		"/test.Echo/Cancel": func(s grpc.ServerStream) error {
			b := []byte("partial")
			_ = s.SendMsg(&b)
			return status.Error(codes.Canceled, "backend gave up")
		},
	})
	cc := startGRPCGateway(t, newGRPCRouter(t, grpcRoute(be.target())))

	s, err := cc.NewStream(testCtx(t), bidiDesc, "/test.Echo/Cancel")
	require.NoError(t, err)
	got, err := recvAll(s)
	assert.Equal(t, []string{"partial"}, got)
	assert.Equal(t, codes.Canceled, status.Code(err))
}

func TestGRPC_BackendGoingAwayEndsTheCall(t *testing.T) {
	checkLeaks(t)
	inCall := make(chan struct{})
	be := startGRPCBackend(t, map[string]grpcHandler{"/test.Echo/Hang": func(s grpc.ServerStream) error {
		close(inCall)
		<-s.Context().Done()
		return nil
	}})
	cc := startGRPCGateway(t, newGRPCRouter(t, grpcRoute(be.target())))

	s, err := cc.NewStream(testCtx(t), bidiDesc, "/test.Echo/Hang")
	require.NoError(t, err)
	sendMsg(t, s, "x")
	<-inCall
	be.srv.Stop() // the backend drops every connection
	_, err = recvAll(s)
	assert.Contains(t, []codes.Code{codes.Unavailable, codes.Internal}, status.Code(err), "got %v", err)
}
