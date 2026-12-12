package compression

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// decode inflates body encoded with algorithm.
func decode(t *testing.T, algorithm string, body []byte) []byte {
	t.Helper()
	var r io.Reader
	switch algorithm {
	case "gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		require.NoError(t, err)
		r = zr
	case "br":
		r = brotli.NewReader(bytes.NewReader(body))
	default:
		t.Fatalf("unknown algorithm %q", algorithm)
	}
	out, err := io.ReadAll(r)
	require.NoError(t, err)
	return out
}

func TestEncoder_RoundTrip(t *testing.T) {
	payload := []byte(strings.Repeat(`{"id":42,"name":"gatekeeper","tags":["a","b"]},`, 200))
	for _, tc := range []struct {
		algorithm string
		level     int
	}{{"gzip", 1}, {"gzip", 6}, {"gzip", 9}, {"br", 0}, {"br", 4}, {"br", 11}} {
		var buf bytes.Buffer
		enc, err := NewEncoder(tc.algorithm, tc.level, &buf)
		require.NoError(t, err)
		_, err = enc.Write(payload)
		require.NoError(t, err)
		require.NoError(t, enc.Close())
		Release(tc.algorithm, tc.level, enc)

		assert.Less(t, buf.Len(), len(payload)/5, "%s level %d compresses repetitive JSON", tc.algorithm, tc.level)
		assert.Equal(t, payload, decode(t, tc.algorithm, buf.Bytes()), "%s level %d", tc.algorithm, tc.level)
	}
}

func TestEncoder_FlushPushesDataThrough(t *testing.T) {
	for _, algorithm := range []string{"gzip", "br"} {
		var buf bytes.Buffer
		enc, err := NewEncoder(algorithm, 5, &buf)
		require.NoError(t, err)
		_, err = enc.Write([]byte("data: first event\n\n"))
		require.NoError(t, err)
		require.NoError(t, enc.Flush())
		assert.NotZero(t, buf.Len(), "%s: a flush writes what's compressed so far", algorithm)
		require.NoError(t, enc.Close())
	}
}

func TestEncoder_PooledEncoderStartsClean(t *testing.T) {
	for _, algorithm := range []string{"gzip", "br"} {
		var first bytes.Buffer
		enc, err := NewEncoder(algorithm, 5, &first)
		require.NoError(t, err)
		_, _ = enc.Write([]byte("first response"))
		require.NoError(t, enc.Close())
		Release(algorithm, 5, enc)

		var second bytes.Buffer
		enc2, err := NewEncoder(algorithm, 5, &second)
		require.NoError(t, err)
		_, _ = enc2.Write([]byte("second response"))
		require.NoError(t, enc2.Close())
		Release(algorithm, 5, enc2)

		assert.Equal(t, "second response", string(decode(t, algorithm, second.Bytes())), algorithm)
		assert.Equal(t, "first response", string(decode(t, algorithm, first.Bytes())), "%s: the first stream is untouched", algorithm)
	}
}

func TestEncoder_UnknownAlgorithm(t *testing.T) {
	_, err := NewEncoder("deflate", 5, io.Discard)
	assert.ErrorContains(t, err, "unsupported algorithm")
}
