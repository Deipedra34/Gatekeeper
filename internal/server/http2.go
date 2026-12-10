package server

import (
	"fmt"
	"net/http"

	"golang.org/x/net/http2"

	"gatekeeper/internal/config"
)

// ALPN protocol IDs the TLS listener offers, most preferred first.
const (
	alpnHTTP2  = "h2"
	alpnHTTP11 = "http/1.1"
)

// configureHTTP2 applies cfg's HTTP/2 limits to srv. It goes through
// x/net/http2's ConfigureServer, the supported way to give HTTP/2 its own
// idle timeout, which also registers the graceful shutdown hook: Shutdown
// sends every HTTP/2 connection a GOAWAY before waiting for its streams.
// srv.TLSConfig, when set, ends up offering exactly "h2" and "http/1.1"
// over ALPN.
//
// SETTINGS_MAX_HEADER_LIST_SIZE is derived from srv.MaxHeaderBytes, so
// the caller sets that from cfg.MaxHeaderListSize.
func configureHTTP2(srv *http.Server, cfg config.HTTP2Config) error {
	if err := http2.ConfigureServer(srv, &http2.Server{
		MaxConcurrentStreams: cfg.MaxConcurrentStreams,
		MaxReadFrameSize:     cfg.MaxReadFrameSize,
		IdleTimeout:          cfg.IdleTimeout.Duration,
	}); err != nil {
		return fmt.Errorf("server.http2: %w", err)
	}
	return nil
}

// enableH2C makes the plain-HTTP srv accept cleartext HTTP/2 with prior
// knowledge (the client opens with the HTTP/2 preface, as gRPC clients
// do) alongside HTTP/1.1, under cfg's limits. The HTTP/1.1 Upgrade: h2c
// dance is not supported.
func enableH2C(srv *http.Server, cfg config.HTTP2Config) error {
	var p http.Protocols
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	srv.Protocols = &p
	return configureHTTP2(srv, cfg)
}
