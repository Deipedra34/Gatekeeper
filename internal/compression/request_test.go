package compression

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	require.NoError(t, err)
	_, err = zw.Write(data)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func postWith(body []byte, encoding string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/items", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	req.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return req
}

func TestDecompressRequest_Gzip(t *testing.T) {
	plain := []byte(`{"name":"widget","tags":["a","b"]}`)
	for _, encoding := range []string{"gzip", "x-gzip", "GZIP", "identity, gzip"} {
		req := postWith(gzipped(t, plain), encoding)
		out, err := DecompressRequest(req, 1<<20)
		require.NoError(t, err, encoding)
		body, err := io.ReadAll(out.Body)
		require.NoError(t, err)
		assert.Equal(t, plain, body, encoding)
		assert.Empty(t, out.Header.Get("Content-Encoding"), "the body is plain now")
		assert.EqualValues(t, len(plain), out.ContentLength)
		assert.Equal(t, strconv.Itoa(len(plain)), out.Header.Get("Content-Length"))
		assert.Equal(t, encoding, req.Header.Get("Content-Encoding"), "the original request is left alone")

		again, err := out.GetBody()
		require.NoError(t, err)
		replay, _ := io.ReadAll(again)
		assert.Equal(t, plain, replay, "a retry can replay the plain body")
	}
}

func TestDecompressRequest_PlainBodiesPassThrough(t *testing.T) {
	for _, encoding := range []string{"", "identity"} {
		req := postWith([]byte(`{"a":1}`), encoding)
		out, err := DecompressRequest(req, 1<<20)
		require.NoError(t, err)
		assert.Same(t, req, out, "nothing to do: the very same request")
	}
}

func TestDecompressRequest_UnsupportedEncodings(t *testing.T) {
	for _, encoding := range []string{"br", "deflate", "zstd", "gzip, gzip", "gzip, br", "compress"} {
		_, err := DecompressRequest(postWith([]byte("x"), encoding), 1<<20)
		require.ErrorIs(t, err, ErrUnsupportedEncoding, encoding)
		assert.Equal(t, http.StatusUnsupportedMediaType, StatusFor(err), encoding)
	}
}

func TestDecompressRequest_ZipBombIsStoppedAtTheLimit(t *testing.T) {
	// 64 MiB of zeros compresses to about 64 KiB.
	bomb := gzipped(t, make([]byte, 64<<20))
	require.Less(t, len(bomb), 1<<20)

	_, err := DecompressRequest(postWith(bomb, "gzip"), 1<<20)
	require.ErrorIs(t, err, ErrBodyTooLarge)
	assert.Equal(t, http.StatusRequestEntityTooLarge, StatusFor(err))
}

func TestDecompressRequest_LimitIsInclusive(t *testing.T) {
	plain := bytes.Repeat([]byte("a"), 1000)
	_, err := DecompressRequest(postWith(gzipped(t, plain), "gzip"), 1000)
	assert.NoError(t, err, "exactly at the limit is fine")
	_, err = DecompressRequest(postWith(gzipped(t, plain), "gzip"), 999)
	assert.ErrorIs(t, err, ErrBodyTooLarge, "one byte over isn't")
}

func TestDecompressRequest_CompressedSizeIsCappedToo(t *testing.T) {
	// Endless empty gzip members inflate to nothing, but must not be read
	// forever.
	var members bytes.Buffer
	empty := gzipped(t, nil)
	for members.Len() < 64<<10 {
		members.Write(empty)
	}
	_, err := DecompressRequest(postWith(members.Bytes(), "gzip"), 4096)
	assert.ErrorIs(t, err, ErrBodyTooLarge)
}

func TestDecompressRequest_CorruptBodies(t *testing.T) {
	valid := gzipped(t, []byte(strings.Repeat("hello ", 100)))
	for name, body := range map[string][]byte{
		"not gzip":  []byte("plain text, labelled gzip"),
		"truncated": valid[:len(valid)/2],
		"empty":     nil,
	} {
		_, err := DecompressRequest(postWith(body, "gzip"), 1<<20)
		require.ErrorIs(t, err, ErrCorruptBody, name)
		assert.Equal(t, http.StatusBadRequest, StatusFor(err), name)
	}
}
