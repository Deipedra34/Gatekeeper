// Command grpc-echo is a small gRPC backend for trying Gatekeeper's gRPC
// proxy: the echo.v1.Echo service (unary Say, server-streaming Split,
// bidirectional Chat), the standard grpc.health.v1 health service, and
// server reflection. It serves plaintext HTTP/2 (h2c), so a gateway route
// in front of it needs grpc.backend_h2c: true.
//
//	go run ./examples/grpc-echo -addr :50051
package main

import (
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"

	"gatekeeper/examples/grpc-echo/echo"
)

func main() {
	addr := flag.String("addr", ":50051", "address to listen on")
	flag.Parse()

	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("grpc-echo: %v", err)
	}
	srv := grpc.NewServer()
	echo.Register(srv, echo.Server{})

	hs := health.NewServer()
	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	hs.SetServingStatus(echo.ServiceName, healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(srv, hs)

	reflection.Register(srv)

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		// Tell health checks first, then finish the calls in flight.
		hs.Shutdown()
		srv.GracefulStop()
	}()

	log.Printf("grpc-echo: serving %s, grpc.health.v1, and reflection on %s (plaintext HTTP/2)", echo.ServiceName, lis.Addr())
	if err := srv.Serve(lis); err != nil {
		log.Fatalf("grpc-echo: %v", err)
	}
}
