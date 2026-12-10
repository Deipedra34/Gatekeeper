package echo

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/reflection"
	rpb "google.golang.org/grpc/reflection/grpc_reflection_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func dial(t *testing.T) *grpc.ClientConn {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	Register(srv, Server{})
	reflection.Register(srv)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	cc, err := grpc.NewClient("passthrough:///echo",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return cc
}

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestSay(t *testing.T) {
	cc := dial(t)
	out := new(wrapperspb.StringValue)
	if err := cc.Invoke(testContext(t), SayMethod, wrapperspb.String("hi"), out); err != nil {
		t.Fatal(err)
	}
	if out.GetValue() != "echo: hi" {
		t.Fatalf("Say = %q, want %q", out.GetValue(), "echo: hi")
	}
}

func TestSplit(t *testing.T) {
	cc := dial(t)
	ctx := testContext(t)
	desc := &grpc.StreamDesc{ServerStreams: true}
	s, err := cc.NewStream(ctx, desc, SplitMethod)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SendMsg(wrapperspb.String("one two  three")); err != nil {
		t.Fatal(err)
	}
	_ = s.CloseSend()
	var got []string
	for {
		out := new(wrapperspb.StringValue)
		err := s.RecvMsg(out)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, out.GetValue())
	}
	if len(got) != 3 || got[0] != "one" || got[1] != "two" || got[2] != "three" {
		t.Fatalf("Split = %q", got)
	}

	s, err = cc.NewStream(ctx, desc, SplitMethod)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.SendMsg(wrapperspb.String("  "))
	_ = s.CloseSend()
	if err := s.RecvMsg(new(wrapperspb.StringValue)); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("Split of nothing: %v, want INVALID_ARGUMENT", err)
	}
}

func TestChat(t *testing.T) {
	cc := dial(t)
	s, err := cc.NewStream(testContext(t), &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, ChatMethod)
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range []string{"a", "b"} {
		if err := s.SendMsg(wrapperspb.String(msg)); err != nil {
			t.Fatal(err)
		}
		out := new(wrapperspb.StringValue)
		if err := s.RecvMsg(out); err != nil {
			t.Fatal(err)
		}
		if out.GetValue() != "echo: "+msg {
			t.Fatalf("Chat answered %q to %q", out.GetValue(), msg)
		}
	}
	_ = s.CloseSend()
	if err := s.RecvMsg(new(wrapperspb.StringValue)); !errors.Is(err, io.EOF) {
		t.Fatalf("after CloseSend: %v, want EOF", err)
	}
}

func TestReflectionDescribesTheService(t *testing.T) {
	cc := dial(t)
	s, err := rpb.NewServerReflectionClient(cc).ServerReflectionInfo(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(&rpb.ServerReflectionRequest{
		MessageRequest: &rpb.ServerReflectionRequest_FileContainingSymbol{FileContainingSymbol: ServiceName},
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := s.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if fds := resp.GetFileDescriptorResponse().GetFileDescriptorProto(); len(fds) == 0 {
		t.Fatalf("no file descriptor for %s: %v", ServiceName, resp)
	}
}
