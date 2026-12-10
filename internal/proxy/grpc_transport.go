package proxy

import (
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// newGRPCTransport returns the transport a gRPC route's backend is
// reached through: HTTP/2 only, over TLS with tc (nil: Go's defaults and
// the system trust store) for https:// targets, and — only when h2c is
// set, because the route's grpc.backend_h2c allows it — over cleartext
// HTTP/2 with prior knowledge for http:// targets. Without h2c an
// http:// target fails instead of silently downgrading to HTTP/1.1,
// which can't carry gRPC.
//
// Calls share connections, as gRPC clients do, and idle connections are
// pinged so a backend that vanished without closing them is noticed.
// Environment proxies are not used: CONNECT proxies rarely carry
// HTTP/2 end to end.
func newGRPCTransport(tc *tls.Config, h2c bool) *http.Transport {
	var p http.Protocols
	p.SetHTTP2(true)
	p.SetUnencryptedHTTP2(h2c)
	return &http.Transport{
		Protocols:       &p,
		TLSClientConfig: tc,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConnsPerHost: 4,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: 30 * time.Second,
			PingTimeout:     15 * time.Second,
		},
	}
}
