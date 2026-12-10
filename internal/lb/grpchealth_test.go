package lb

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/protobuf/encoding/protowire"

	"gatekeeper/internal/config"
	"gatekeeper/internal/grpcwire"
	"gatekeeper/internal/metrics"
)

// healthBackend is a gRPC server with the standard health service, over
// h2c, and a backend for it.
func healthBackend(t *testing.T) (*health.Server, *Backend) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	hs := health.NewServer()
	healthpb.RegisterHealthServer(srv, hs)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return hs, NewBackend("/grpc", mustURL(t, "http://"+ln.Addr().String()), Settings{Weight: 1, Transport: h2cTransport(t)})
}

func h2cTransport(t *testing.T) *http.Transport {
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: &p}
	t.Cleanup(tr.CloseIdleConnections)
	return tr
}

func probe(b *Backend, service string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return probeGRPC(ctx, b, service, time.Second)
}

func TestGRPCHealthProbe(t *testing.T) {
	hs, b := healthBackend(t)
	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	hs.SetServingStatus("echo.v1.Echo", healthpb.HealthCheckResponse_SERVING)
	assert.True(t, probe(b, ""), "the whole server")
	assert.True(t, probe(b, "echo.v1.Echo"))

	hs.SetServingStatus("echo.v1.Echo", healthpb.HealthCheckResponse_NOT_SERVING)
	assert.False(t, probe(b, "echo.v1.Echo"))
	assert.True(t, probe(b, ""), "each service has its own status")

	assert.False(t, probe(b, "unknown.Service"), "NOT_FOUND is unhealthy")

	hs.Shutdown() // everything NOT_SERVING
	assert.False(t, probe(b, ""))
}

func TestGRPCHealthProbeFailures(t *testing.T) {
	t.Run("backend down", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := ln.Addr().String()
		ln.Close()
		b := NewBackend("/grpc", mustURL(t, "http://"+addr), Settings{Transport: h2cTransport(t)})
		assert.False(t, probe(b, ""))
	})
	t.Run("not a gRPC server", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		var p http.Protocols
		p.SetUnencryptedHTTP2(true)
		srv.Config.Protocols = &p
		srv.Start()
		t.Cleanup(srv.Close)
		b := NewBackend("/grpc", mustURL(t, srv.URL), Settings{Transport: h2cTransport(t)})
		assert.False(t, probe(b, ""), "an HTTP 200 that isn't gRPC is not healthy")
	})
	t.Run("slower than the timeout", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}))
		var p http.Protocols
		p.SetUnencryptedHTTP2(true)
		srv.Config.Protocols = &p
		srv.Start()
		t.Cleanup(srv.Close)
		b := NewBackend("/grpc", mustURL(t, srv.URL), Settings{Transport: h2cTransport(t)})
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		assert.False(t, probeGRPC(ctx, b, "", 100*time.Millisecond))
		assert.Less(t, time.Since(start), 2*time.Second)
	})
}

func TestServingStatus(t *testing.T) {
	msg := func(fields []byte) []byte { return grpcwire.AppendMessage(nil, fields) }
	var serving []byte
	serving = protowire.AppendTag(serving, 1, protowire.VarintType)
	serving = protowire.AppendVarint(serving, 1)
	assert.Equal(t, uint64(1), servingStatus(msg(serving)))

	// An unknown field before the status is skipped.
	var withExtra []byte
	withExtra = protowire.AppendTag(withExtra, 7, protowire.BytesType)
	withExtra = protowire.AppendString(withExtra, "x")
	withExtra = append(withExtra, serving...)
	assert.Equal(t, uint64(1), servingStatus(msg(withExtra)))

	assert.Zero(t, servingStatus(nil))
	assert.Zero(t, servingStatus(msg(nil)), "an empty response is UNKNOWN")
	compressed := msg(serving)
	compressed[0] = 1
	assert.Zero(t, servingStatus(compressed))
	assert.Zero(t, servingStatus(msg(serving)[:6]), "truncated")
}

func TestGRPCActiveHealthChecks(t *testing.T) {
	hs, b := healthBackend(t)
	hs.SetServingStatus("echo.v1.Echo", healthpb.HealthCheckResponse_SERVING)
	p := NewPool(PoolConfig{Route: "/grpc", HealthCheck: config.HealthCheckConfig{
		Enabled: true, Type: config.HealthCheckGRPC, GRPCService: "echo.v1.Echo", Path: "/health",
		Interval: config.Duration{Duration: 20 * time.Millisecond}, Timeout: config.Duration{Duration: 500 * time.Millisecond},
		HealthyThreshold: 1, UnhealthyThreshold: 2,
	}}, []*Backend{b}, metrics.New(), quiet)
	p.Start()
	t.Cleanup(p.Stop)

	time.Sleep(100 * time.Millisecond)
	assert.True(t, b.Healthy())
	hs.SetServingStatus("echo.v1.Echo", healthpb.HealthCheckResponse_NOT_SERVING)
	require.Eventually(t, func() bool { return !b.Healthy() }, 2*time.Second, 5*time.Millisecond, "NOT_SERVING takes it out")
	hs.SetServingStatus("echo.v1.Echo", healthpb.HealthCheckResponse_SERVING)
	require.Eventually(t, b.Healthy, 2*time.Second, 5*time.Millisecond, "SERVING puts it back")
}
