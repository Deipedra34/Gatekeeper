package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"gatekeeper/examples/grpc-echo/echo"
	"gatekeeper/internal/certgen"
	"gatekeeper/internal/config"
	"gatekeeper/internal/gateway"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/ratelimiter/store"
)

// tlsEchoBackend serves the echo service over TLS with pki's server
// certificate.
func tlsEchoBackend(t *testing.T, pki *certgen.DevPKI) string {
	t.Helper()
	creds, err := credentials.NewServerTLSFromFile(pki.ServerFile, pki.ServerKeyFile)
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(grpc.Creds(creds))
	echo.Register(srv, echo.Server{})
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return "https://" + ln.Addr().String()
}

// gRPC over TLS end to end: ALPN negotiates h2 with a gRPC client, mTLS
// authenticates the call, and the gateway reaches a TLS backend with the
// route's backend_tls settings.
func TestGRPCOverTLSWithMTLSAndBackendTLS(t *testing.T) {
	pki := newPKI(t)
	backend := tlsEchoBackend(t, pki)

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(fmt.Sprintf(`
rate_limit:
  algorithm: fixed_window
  scope: api_key
  tiers:
    default: {requests_per_second: 100, burst: 100}
auth:
  enabled: true
  api_keys: ["k1"]
  mtls:
    tiers:
      default: {cn: ["dev-client"]}
routes:
  - target: %q
    auth_mode: mtls
    backend_tls:
      enabled: true
      ca_file: %q
    grpc:
      enabled: true
      match: [{service: echo.v1.Echo}]
tls:
  enabled: true
  cert_file: %q
  key_file: %q
  client_auth: verify_if_given
  client_ca_file: %q
`, backend, pki.CAFile, pki.ServerFile, pki.ServerKeyFile, pki.CAFile)), 0o600))
	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	st := store.NewMemoryStore()
	t.Cleanup(func() { st.Close() })
	gw, err := gateway.New(cfg, cfgPath, st, metrics.New(), log.New(io.Discard, "", 0))
	require.NoError(t, err)
	t.Cleanup(gw.Close)
	r := start(t, cfg, gw)

	roots := x509.NewCertPool()
	roots.AddCert(pki.CA.Cert)
	dial := func(cert *certgen.KeyPair) *grpc.ClientConn {
		tc := &tls.Config{RootCAs: roots, ServerName: "localhost"}
		if cert != nil {
			c := &tls.Certificate{Certificate: [][]byte{cert.Cert.Raw}, PrivateKey: cert.Key, Leaf: cert.Cert}
			tc.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return c, nil }
		}
		cc, err := grpc.NewClient("passthrough:///"+r.addr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
		require.NoError(t, err)
		t.Cleanup(func() { _ = cc.Close() })
		return cc
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var p peer.Peer
	out := new(wrapperspb.StringValue)
	require.NoError(t, dial(pki.Client).Invoke(ctx, echo.SayMethod, wrapperspb.String("over TLS"), out, grpc.Peer(&p)))
	assert.Equal(t, "echo: over TLS", out.GetValue())
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	require.True(t, ok)
	assert.Equal(t, "h2", tlsInfo.State.NegotiatedProtocol, "gRPC clients get HTTP/2 through ALPN")

	err = dial(nil).Invoke(ctx, echo.SayMethod, wrapperspb.String("no certificate"), new(wrapperspb.StringValue))
	assert.Equal(t, codes.Unauthenticated, status.Code(err), "mTLS route without a client certificate")
}
