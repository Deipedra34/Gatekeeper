package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTP2Config_Defaults(t *testing.T) {
	cfg, err := loadYAML(t, minimalRoutes)
	require.NoError(t, err)
	h := cfg.Server.HTTP2
	assert.False(t, h.AllowH2C, "h2c is off unless asked for")
	assert.Equal(t, uint32(250), h.MaxConcurrentStreams)
	assert.Equal(t, 1<<20, h.MaxHeaderListSize)
	assert.Equal(t, uint32(1<<20), h.MaxReadFrameSize)
	assert.Equal(t, cfg.Server.IdleTimeout, h.IdleTimeout, "defaults to server.idle_timeout")
	assert.Equal(t, 5*time.Second, h.DrainTimeout.Duration)
}

func TestHTTP2Config_Set(t *testing.T) {
	cfg, err := loadYAML(t, `
server:
  listen_addr: ":8080"
  http2:
    allow_h2c: true
    max_concurrent_streams: 50
    max_header_list_size: 65536
    max_read_frame_size: 32768
    idle_timeout: 2m
    drain_timeout: 3s
`+minimalRoutes)
	require.NoError(t, err)
	h := cfg.Server.HTTP2
	assert.True(t, h.AllowH2C)
	assert.Equal(t, uint32(50), h.MaxConcurrentStreams)
	assert.Equal(t, 65536, h.MaxHeaderListSize)
	assert.Equal(t, uint32(32768), h.MaxReadFrameSize)
	assert.Equal(t, 2*time.Minute, h.IdleTimeout.Duration)
	assert.Equal(t, 3*time.Second, h.DrainTimeout.Duration)
}

func TestHTTP2Config_Validation(t *testing.T) {
	cases := []struct{ name, http2, extra, wantErr string }{
		{"tiny header list", "max_header_list_size: 100", "", "max_header_list_size must be at least"},
		{"frame size below the HTTP/2 minimum", "max_read_frame_size: 1024", "", "max_read_frame_size must be between"},
		{"frame size above the HTTP/2 maximum", "max_read_frame_size: 16777216", "", "max_read_frame_size must be between"},
		{"negative idle timeout", "idle_timeout: -1s", "", "idle_timeout must be >= 0"},
		{"drain past the shutdown window", "drain_timeout: 10s", "", "drain_timeout must be >= 0 and below"},
		{"h2c with TLS", "allow_h2c: true", `
tls:
  enabled: true
  cert_file: cert.pem
  key_file: key.pem
`, "allow_h2c is for a plain-HTTP listener"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadYAML(t, `
server:
  listen_addr: ":8080"
  http2:
    `+tc.http2+"\n"+tc.extra+minimalRoutes)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}
