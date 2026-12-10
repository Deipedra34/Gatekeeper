// Package echo is the demo gRPC echo service: echo.v1.Echo, with a unary
// method (Say), a server-streaming one (Split), and a bidirectional one
// (Chat), over google.protobuf.StringValue messages so it needs no
// generated code. Its description (echo.proto) is registered with the
// protobuf registry, so server reflection can serve it.
package echo

import (
	"context"
	"errors"
	"io"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// ServiceName is the service's full name.
const ServiceName = "echo.v1.Echo"

// Method paths, as a client calls them.
const (
	SayMethod   = "/" + ServiceName + "/Say"
	SplitMethod = "/" + ServiceName + "/Split"
	ChatMethod  = "/" + ServiceName + "/Chat"
)

// Server implements echo.v1.Echo.
type Server struct{}

// Say answers with the request's text, prefixed with "echo: ".
func (Server) Say(_ context.Context, in *wrapperspb.StringValue) (*wrapperspb.StringValue, error) {
	return wrapperspb.String("echo: " + in.GetValue()), nil
}

// Split streams the request's text back one word per message.
func (Server) Split(in *wrapperspb.StringValue, stream grpc.ServerStream) error {
	words := strings.Fields(in.GetValue())
	if len(words) == 0 {
		return status.Error(codes.InvalidArgument, "nothing to split: send some words")
	}
	for _, w := range words {
		if err := stream.SendMsg(wrapperspb.String(w)); err != nil {
			return err
		}
	}
	return nil
}

// Chat answers every message the client sends with "echo: " and the
// message, until the client closes its side.
func (Server) Chat(stream grpc.ServerStream) error {
	for {
		in := new(wrapperspb.StringValue)
		err := stream.RecvMsg(in)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := stream.SendMsg(wrapperspb.String("echo: " + in.GetValue())); err != nil {
			return err
		}
	}
}

// Register registers srv as echo.v1.Echo on s.
func Register(s grpc.ServiceRegistrar, srv Server) {
	s.RegisterService(&serviceDesc, srv)
}

var serviceDesc = grpc.ServiceDesc{
	ServiceName: ServiceName,
	HandlerType: (*any)(nil),
	Methods: []grpc.MethodDesc{{
		MethodName: "Say",
		Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
			in := new(wrapperspb.StringValue)
			if err := dec(in); err != nil {
				return nil, err
			}
			call := func(ctx context.Context, req any) (any, error) {
				return srv.(Server).Say(ctx, req.(*wrapperspb.StringValue))
			}
			if interceptor == nil {
				return call(ctx, in)
			}
			return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: SayMethod}, call)
		},
	}},
	Streams: []grpc.StreamDesc{
		{
			StreamName:    "Split",
			ServerStreams: true,
			Handler: func(srv any, stream grpc.ServerStream) error {
				in := new(wrapperspb.StringValue)
				if err := stream.RecvMsg(in); err != nil {
					return err
				}
				return srv.(Server).Split(in, stream)
			},
		},
		{
			StreamName:    "Chat",
			ServerStreams: true,
			ClientStreams: true,
			Handler: func(srv any, stream grpc.ServerStream) error {
				return srv.(Server).Chat(stream)
			},
		},
	},
	Metadata: "echo.proto",
}

// The description of echo.proto, registered so reflection can serve it.
func init() {
	str := func(s string) *string { return &s }
	method := func(name string, clientStreams, serverStreams bool) *descriptorpb.MethodDescriptorProto {
		m := &descriptorpb.MethodDescriptorProto{
			Name:       str(name),
			InputType:  str(".google.protobuf.StringValue"),
			OutputType: str(".google.protobuf.StringValue"),
		}
		if clientStreams {
			m.ClientStreaming = &clientStreams
		}
		if serverStreams {
			m.ServerStreaming = &serverStreams
		}
		return m
	}
	fd := &descriptorpb.FileDescriptorProto{
		Name:       str("echo.proto"),
		Package:    str("echo.v1"),
		Dependency: []string{"google/protobuf/wrappers.proto"},
		Syntax:     str("proto3"),
		Options:    &descriptorpb.FileOptions{GoPackage: str("gatekeeper/examples/grpc-echo/echo")},
		Service: []*descriptorpb.ServiceDescriptorProto{{
			Name: str("Echo"),
			Method: []*descriptorpb.MethodDescriptorProto{
				method("Say", false, false),
				method("Split", false, true),
				method("Chat", true, true),
			},
		}},
	}
	file, err := protodesc.NewFile(fd, protoregistry.GlobalFiles)
	if err != nil {
		panic("echo: describing echo.proto: " + err.Error())
	}
	if err := protoregistry.GlobalFiles.RegisterFile(file); err != nil {
		panic("echo: registering echo.proto: " + err.Error())
	}
}
