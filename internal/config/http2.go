package config

import (
	"fmt"
	"time"
)

// Defaults and bounds for the server.http2 section.
const (
	// DefaultHTTP2MaxConcurrentStreams matches Go's own default, so a
	// config without an http2 section negotiates exactly what it did
	// before the section existed.
	DefaultHTTP2MaxConcurrentStreams = 250
	// DefaultHTTP2MaxHeaderListSize is net/http's DefaultMaxHeaderBytes.
	DefaultHTTP2MaxHeaderListSize = 1 << 20
	// DefaultHTTP2MaxReadFrameSize is Go's default largest frame it is
	// willing to read.
	DefaultHTTP2MaxReadFrameSize = 1 << 20

	// The frame sizes RFC 9113 allows SETTINGS_MAX_FRAME_SIZE to take.
	minHTTP2FrameSize = 1 << 14
	maxHTTP2FrameSize = 1<<24 - 1

	// minHTTP2HeaderListSize keeps max_header_list_size from being set so
	// low that ordinary requests can't get through.
	minHTTP2HeaderListSize = 4 << 10

	// DefaultHTTP2DrainTimeout is how long open gRPC streams may go on
	// after a shutdown's GOAWAY.
	DefaultHTTP2DrainTimeout = 5 * time.Second
)

// ShutdownTimeout is the window a graceful shutdown (SIGINT/SIGTERM) has
// to drain the listeners before connections are dropped.
const ShutdownTimeout = 10 * time.Second

// HTTP2Config holds the HTTP/2 limits of the main listener. HTTP/2 is
// negotiated over TLS (ALPN "h2"); these settings apply to it whenever
// the listener speaks HTTP/2 at all. Like the rest of server.*, they are
// read at startup only.
type HTTP2Config struct {
	// AllowH2C serves cleartext HTTP/2 ("h2c", with prior knowledge, as
	// gRPC clients send it) on a plain-HTTP listener, next to HTTP/1.1.
	// Off by default: without TLS, HTTP/2 is refused. Meant for local
	// development; it can't be combined with tls.enabled.
	AllowH2C bool `yaml:"allow_h2c"`

	// MaxConcurrentStreams caps the streams (requests, including gRPC
	// calls) one client connection may have open at once. Defaults to
	// 250.
	MaxConcurrentStreams uint32 `yaml:"max_concurrent_streams"`

	// MaxHeaderListSize caps the size of a request's header block, in
	// bytes, as advertised in SETTINGS_MAX_HEADER_LIST_SIZE. It also
	// bounds HTTP/1.1 request headers, which share the setting. Defaults
	// to 1 MiB, Go's default.
	MaxHeaderListSize int `yaml:"max_header_list_size"`

	// MaxReadFrameSize is the largest frame the server reads, between
	// 16 KiB and 16 MiB - 1. Defaults to 1 MiB.
	MaxReadFrameSize uint32 `yaml:"max_read_frame_size"`

	// IdleTimeout closes an HTTP/2 connection that has had no open stream
	// for this long, with a GOAWAY. Defaults to server.idle_timeout.
	IdleTimeout Duration `yaml:"idle_timeout"`

	// DrainTimeout is how long, after a graceful shutdown sent every
	// HTTP/2 connection a GOAWAY, gRPC streams still open may go on
	// before the gateway ends them with UNAVAILABLE so the shutdown can
	// finish. Defaults to 5s; must stay below the 10s shutdown window.
	DrainTimeout Duration `yaml:"drain_timeout"`
}

func (h *HTTP2Config) applyDefaults(server ServerConfig) {
	if h.MaxConcurrentStreams == 0 {
		h.MaxConcurrentStreams = DefaultHTTP2MaxConcurrentStreams
	}
	if h.MaxHeaderListSize == 0 {
		h.MaxHeaderListSize = DefaultHTTP2MaxHeaderListSize
	}
	if h.MaxReadFrameSize == 0 {
		h.MaxReadFrameSize = DefaultHTTP2MaxReadFrameSize
	}
	if h.IdleTimeout.Duration == 0 {
		h.IdleTimeout = server.IdleTimeout
	}
	if h.DrainTimeout.Duration == 0 {
		h.DrainTimeout.Duration = DefaultHTTP2DrainTimeout
	}
}

// WithDefaults returns h with every unset field defaulted, for a config
// built without going through Load (as tests do).
func (h HTTP2Config) WithDefaults(server ServerConfig) HTTP2Config {
	h.applyDefaults(server)
	if h.IdleTimeout.Duration == 0 {
		h.IdleTimeout.Duration = 60 * time.Second
	}
	return h
}

func (h HTTP2Config) validate() error {
	if h.MaxHeaderListSize < minHTTP2HeaderListSize {
		return fmt.Errorf("server.http2.max_header_list_size must be at least %d bytes", minHTTP2HeaderListSize)
	}
	if h.MaxReadFrameSize < minHTTP2FrameSize || h.MaxReadFrameSize > maxHTTP2FrameSize {
		return fmt.Errorf("server.http2.max_read_frame_size must be between %d and %d bytes", minHTTP2FrameSize, maxHTTP2FrameSize)
	}
	if h.IdleTimeout.Duration < 0 {
		return fmt.Errorf("server.http2.idle_timeout must be >= 0")
	}
	if h.DrainTimeout.Duration < 0 || h.DrainTimeout.Duration >= ShutdownTimeout {
		return fmt.Errorf("server.http2.drain_timeout must be >= 0 and below the %s shutdown window", ShutdownTimeout)
	}
	return nil
}
