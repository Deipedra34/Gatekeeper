package gateway_test

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// compressibleJSON is a few KiB of JSON, past the default
// min_size_bytes.
var compressibleJSON = "[" + strings.TrimSuffix(strings.Repeat(`{"id":7,"name":"gadget","ok":true},`, 120), ",") + "]"

func newJSONBackend(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, compressibleJSON)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func gunzip(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	zr, err := gzip.NewReader(rec.Body)
	require.NoError(t, err)
	out, err := io.ReadAll(zr)
	require.NoError(t, err)
	return string(out)
}

const adminCompression = `
    compression: {enabled: true, algorithms: [gzip]}
`

func TestGatewayCompression_CompressesEndToEndAndLogsTheEncoding(t *testing.T) {
	be := newJSONBackend(t)
	h := newACHarness(t, acYAML(be.URL, 100, adminCompression, ""))

	rec := h.get("/admin/items", "198.51.100.1:1", "Accept-Encoding", "gzip, br")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"), "br isn't among the route's algorithms")
	assert.Equal(t, compressibleJSON, gunzip(t, rec))
	assert.Contains(t, h.logs.String(), "encoding=gzip")

	rec = h.get("/items", "198.51.100.1:1", "Accept-Encoding", "gzip")
	assert.Empty(t, rec.Header().Get("Content-Encoding"), "the other route doesn't compress")
	assert.Equal(t, compressibleJSON, rec.Body.String())
}

func TestGatewayCompression_ReloadTogglesCompression(t *testing.T) {
	be := newJSONBackend(t)
	h := newACHarness(t, acYAML(be.URL, 100, "", ""))
	assert.Empty(t, h.get("/admin/items", "198.51.100.1:1", "Accept-Encoding", "gzip").Header().Get("Content-Encoding"))

	h.rewrite(t, acYAML(be.URL, 100, adminCompression, ""))
	require.NoError(t, h.gw.Reload())
	rec := h.get("/admin/items", "198.51.100.1:1", "Accept-Encoding", "gzip")
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"), "turned on by the reload")
	assert.Equal(t, compressibleJSON, gunzip(t, rec))

	h.rewrite(t, acYAML(be.URL, 100, `
    compression: {enabled: true, algorithms: [gzip], level: {gzip: 42}}
`, ""))
	require.Error(t, h.gw.Reload(), "an invalid level is refused")
	assert.Equal(t, "gzip", h.get("/admin/items", "198.51.100.1:1", "Accept-Encoding", "gzip").Header().Get("Content-Encoding"),
		"the running config is kept")

	h.rewrite(t, acYAML(be.URL, 100, "", ""))
	require.NoError(t, h.gw.Reload())
	rec = h.get("/admin/items", "198.51.100.1:1", "Accept-Encoding", "gzip")
	assert.Empty(t, rec.Header().Get("Content-Encoding"), "turned off by the reload")
	assert.Equal(t, compressibleJSON, rec.Body.String())
}
