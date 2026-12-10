package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"gatekeeper/internal/config"
)

// protoHandler answers with the protocol the request came over.
var protoHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	_, _ = io.WriteString(w, r.Proto)
})

// negotiate opens a TLS connection to addr offering protos over ALPN and
// returns the protocol the server picked.
func negotiate(t *testing.T, roots *x509.CertPool, addr string, protos ...string) string {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: roots, NextProtos: protos, ServerName: "localhost"})
	require.NoError(t, err)
	defer conn.Close()
	return conn.ConnectionState().NegotiatedProtocol
}

func TestHTTP2_ALPNOffersH2AndHTTP11(t *testing.T) {
	pki := newPKI(t)
	r := start(t, baseConfig(tlsConfigFor(pki)), protoHandler)
	roots := x509.NewCertPool()
	roots.AddCert(pki.CA.Cert)

	assert.Equal(t, "h2", negotiate(t, roots, r.addr, "h2", "http/1.1"), "HTTP/2 is preferred")
	assert.Equal(t, "http/1.1", negotiate(t, roots, r.addr, "http/1.1"), "HTTP/1.1 clients still work")
	assert.Equal(t, "", negotiate(t, roots, r.addr), "no ALPN: plain TLS, HTTP/1.1")

	c := client(pki, nil, nil)
	c.Transport.(*http.Transport).ForceAttemptHTTP2 = true
	resp, err := c.Get("https://" + r.addr + "/")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.Equal(t, "HTTP/2.0", string(body))
}

// h2cClient speaks cleartext HTTP/2 with prior knowledge, as gRPC clients
// do.
func h2cClient() *http.Client {
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Protocols: &p}}
}

func TestHTTP2_H2COnlyWhenAllowed(t *testing.T) {
	t.Run("off by default", func(t *testing.T) {
		r := start(t, baseConfig(config.TLSConfig{}), protoHandler)
		resp, err := h2cClient().Get("http://" + r.addr + "/")
		if err == nil {
			resp.Body.Close()
			assert.NotEqual(t, 2, resp.ProtoMajor, "cleartext HTTP/2 must be refused")
		}
		resp, err = http.Get("http://" + r.addr + "/")
		require.NoError(t, err)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		assert.Equal(t, "HTTP/1.1", string(body))
	})
	t.Run("allow_h2c", func(t *testing.T) {
		cfg := baseConfig(config.TLSConfig{})
		cfg.Server.HTTP2.AllowH2C = true
		r := start(t, cfg, protoHandler)
		resp, err := h2cClient().Get("http://" + r.addr + "/")
		require.NoError(t, err)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		assert.Equal(t, "HTTP/2.0", string(body))

		resp, err = http.Get("http://" + r.addr + "/")
		require.NoError(t, err, "HTTP/1.1 keeps working next to h2c")
		body, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		assert.Equal(t, "HTTP/1.1", string(body))
	})
}

// h2Conn is a raw HTTP/2 client connection, for looking at frames.
type h2Conn struct {
	net.Conn
	fr  *http2.Framer
	enc *hpack.Encoder
	buf bytes.Buffer
}

func dialH2C(t *testing.T, addr string) *h2Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = io.WriteString(conn, http2.ClientPreface)
	require.NoError(t, err)
	c := &h2Conn{Conn: conn, fr: http2.NewFramer(conn, conn)}
	c.enc = hpack.NewEncoder(&c.buf)
	require.NoError(t, c.fr.WriteSettings())
	return c
}

// serverSettings reads frames until the server's SETTINGS.
func (c *h2Conn) serverSettings(t *testing.T) map[http2.SettingID]uint32 {
	t.Helper()
	for {
		f, err := c.fr.ReadFrame()
		require.NoError(t, err)
		if sf, ok := f.(*http2.SettingsFrame); ok && !sf.IsAck() {
			out := map[http2.SettingID]uint32{}
			_ = sf.ForeachSetting(func(s http2.Setting) error { out[s.ID] = s.Val; return nil })
			return out
		}
	}
}

func (c *h2Conn) get(t *testing.T, stream uint32, path string) {
	t.Helper()
	c.buf.Reset()
	for _, hf := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "http"},
		{Name: ":authority", Value: "localhost"}, {Name: ":path", Value: path},
	} {
		require.NoError(t, c.enc.WriteField(hf))
	}
	require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: stream, BlockFragment: c.buf.Bytes(), EndStream: true, EndHeaders: true,
	}))
}

func TestHTTP2_SettingsAdvertiseTheLimits(t *testing.T) {
	cfg := baseConfig(config.TLSConfig{})
	cfg.Server.HTTP2 = config.HTTP2Config{
		AllowH2C:             true,
		MaxConcurrentStreams: 7,
		MaxHeaderListSize:    32 << 10,
		MaxReadFrameSize:     64 << 10,
	}
	r := start(t, cfg, protoHandler)
	settings := dialH2C(t, r.addr).serverSettings(t)
	assert.Equal(t, uint32(7), settings[http2.SettingMaxConcurrentStreams])
	assert.Equal(t, uint32(64<<10), settings[http2.SettingMaxFrameSize])
	assert.InDelta(t, 32<<10, settings[http2.SettingMaxHeaderListSize], 4<<10, "max_header_list_size (net/http adds a little slack)")
}

func TestHTTP2_DefaultLimits(t *testing.T) {
	cfg := baseConfig(config.TLSConfig{})
	cfg.Server.HTTP2.AllowH2C = true
	r := start(t, cfg, protoHandler)
	settings := dialH2C(t, r.addr).serverSettings(t)
	assert.Equal(t, uint32(config.DefaultHTTP2MaxConcurrentStreams), settings[http2.SettingMaxConcurrentStreams])
	assert.Equal(t, uint32(config.DefaultHTTP2MaxReadFrameSize), settings[http2.SettingMaxFrameSize])
}

// A graceful shutdown tells HTTP/2 clients to stop opening streams with a
// GOAWAY, then lets the streams in flight finish.
func TestHTTP2_GracefulShutdownSendsGOAWAY(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
		_, _ = io.WriteString(w, "finished")
	})
	cfg := baseConfig(config.TLSConfig{})
	cfg.Server.HTTP2.AllowH2C = true
	mainLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	cfg.Server.ListenAddr = mainLn.Addr().String()
	srv, err := New(cfg, handler, nil, nil)
	require.NoError(t, err)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(mainLn, nil) }()

	c := dialH2C(t, cfg.Server.ListenAddr)
	c.serverSettings(t)
	c.get(t, 1, "/slow")
	<-started

	shutdown := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdown <- srv.Shutdown(ctx)
	}()

	var goAway *http2.GoAwayFrame
	for goAway == nil {
		f, err := c.fr.ReadFrame()
		require.NoError(t, err, "the server should send GOAWAY before closing")
		if g, ok := f.(*http2.GoAwayFrame); ok {
			goAway = g
		}
	}
	assert.Equal(t, http2.ErrCodeNo, goAway.ErrCode, "a graceful GOAWAY")
	assert.GreaterOrEqual(t, goAway.LastStreamID, uint32(1), "the stream in flight may finish")

	close(release)
	var body bytes.Buffer
	for done := false; !done; {
		f, err := c.fr.ReadFrame()
		require.NoError(t, err)
		switch f := f.(type) {
		case *http2.DataFrame:
			body.Write(f.Data())
			done = f.StreamEnded()
		case *http2.HeadersFrame:
			done = f.StreamEnded()
		case *http2.RSTStreamFrame:
			t.Fatalf("stream reset instead of finished: %v", f.ErrCode)
		}
	}
	assert.Equal(t, "finished", body.String())
	assert.NoError(t, <-shutdown)
	assert.NoError(t, <-served)
}
