package compression

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
)

// testPolicy is a policy built from a compression section with defaults
// applied, adjusted by edit.
func testPolicy(edit func(*config.RouteCompression)) *Policy {
	c := config.RouteCompression{
		Enabled:              true,
		Algorithms:           []string{"br", "gzip"},
		MinSizeBytes:         1024,
		ContentTypes:         config.DefaultCompressionContentTypes,
		MaxDecompressedBytes: 1 << 20,
	}
	if edit != nil {
		edit(&c)
	}
	return NewPolicy(c)
}

var jsonBody = strings.Repeat(`{"id":1,"name":"item","price":9.99},`, 100) // ~3.6 KB

// respond runs handler behind a compressing writer for a request with
// the given Accept-Encoding (none when acceptEncoding is "-"), and
// returns the recorded response and what the writer made of it.
func respond(t *testing.T, p *Policy, method, acceptEncoding string, handler http.HandlerFunc) (*httptest.ResponseRecorder, Result) {
	t.Helper()
	req := httptest.NewRequest(method, "/api/items", nil)
	if acceptEncoding != "-" {
		req.Header.Set("Accept-Encoding", acceptEncoding)
	}
	rec := httptest.NewRecorder()
	cw := p.NewWriter(rec, req)
	handler(cw, req)
	require.NoError(t, cw.Close())
	return rec, cw.Result()
}

// jsonHandler answers with body as JSON, declaring its length when
// withLength.
func jsonHandler(body string, withLength bool, extra http.Header) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if withLength {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
		for k, v := range extra {
			w.Header()[k] = v
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}
}

func TestWriter_CompressesWithTheNegotiatedAlgorithm(t *testing.T) {
	for _, tc := range []struct{ accept, want string }{
		{"gzip", "gzip"},
		{"br", "br"},
		{"gzip, br", "br"},
		{"br;q=0.5, gzip", "gzip"},
	} {
		rec, res := respond(t, testPolicy(nil), http.MethodGet, tc.accept, jsonHandler(jsonBody, true, nil))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, tc.want, rec.Header().Get("Content-Encoding"), tc.accept)
		assert.Empty(t, rec.Header().Get("Content-Length"), "the body changed, so its length is gone")
		assert.Equal(t, jsonBody, string(decode(t, tc.want, rec.Body.Bytes())))
		assert.True(t, res.Compressed())
		assert.Equal(t, tc.want, res.Encoding)
		assert.EqualValues(t, len(jsonBody), res.BytesIn)
		assert.EqualValues(t, rec.Body.Len(), res.BytesOut)
		assert.Less(t, res.Ratio(), 0.2)
		assert.GreaterOrEqual(t, res.Duration, time.Duration(0), "timed, though coarse clocks may read 0")
	}
}

func TestWriter_VaryIsAppended(t *testing.T) {
	rec, _ := respond(t, testPolicy(nil), http.MethodGet, "gzip",
		jsonHandler(jsonBody, true, http.Header{"Vary": {"Origin", "Accept-Language"}}))
	assert.Equal(t, []string{"Origin", "Accept-Language", "Accept-Encoding"}, rec.Header().Values("Vary"),
		"the backend's Vary values are kept")

	rec, _ = respond(t, testPolicy(nil), http.MethodGet, "gzip",
		jsonHandler(jsonBody, true, http.Header{"Vary": {"origin, accept-encoding"}}))
	assert.Equal(t, []string{"origin, accept-encoding"}, rec.Header().Values("Vary"), "not listed twice")

	rec, _ = respond(t, testPolicy(nil), http.MethodGet, "gzip", jsonHandler(jsonBody, true, http.Header{"Vary": {"*"}}))
	assert.Equal(t, []string{"*"}, rec.Header().Values("Vary"), "* already covers it")
}

func TestWriter_VaryOnUncompressedResponsesThatCouldBe(t *testing.T) {
	rec, res := respond(t, testPolicy(nil), http.MethodGet, "-", jsonHandler(jsonBody, true, nil))
	assert.Empty(t, rec.Header().Get("Content-Encoding"))
	assert.Equal(t, "Accept-Encoding", rec.Header().Get("Vary"), "a cache must not hand this to a client that accepts gzip, or the other way round")
	assert.Equal(t, SkipClientNoSupport, res.SkipReason)
	assert.Equal(t, strconv.Itoa(len(jsonBody)), rec.Header().Get("Content-Length"), "an uncompressed response keeps its length")
	assert.Equal(t, jsonBody, rec.Body.String())

	rec, _ = respond(t, testPolicy(nil), http.MethodGet, "gzip", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(make([]byte, 4096))
	})
	assert.Empty(t, rec.Header().Get("Vary"), "a type that's never compressed doesn't vary")
}

func TestWriter_ETags(t *testing.T) {
	rec, _ := respond(t, testPolicy(nil), http.MethodGet, "gzip", jsonHandler(jsonBody, true, http.Header{"Etag": {`"v1"`}}))
	assert.Equal(t, `W/"v1"`, rec.Header().Get("ETag"), "a strong ETag becomes weak once the bytes change")

	rec, _ = respond(t, testPolicy(nil), http.MethodGet, "gzip", jsonHandler(jsonBody, true, http.Header{"Etag": {`W/"v1"`}}))
	assert.Equal(t, `W/"v1"`, rec.Header().Get("ETag"), "a weak one stays")

	rec, _ = respond(t, testPolicy(nil), http.MethodGet, "gzip", jsonHandler(jsonBody, true, http.Header{"Etag": {`v1`}}))
	assert.Empty(t, rec.Header().Get("ETag"), "a malformed one can't be made weak, so it's dropped")

	rec, _ = respond(t, testPolicy(nil), http.MethodGet, "-", jsonHandler(jsonBody, true, http.Header{"Etag": {`"v1"`}}))
	assert.Equal(t, `"v1"`, rec.Header().Get("ETag"), "an uncompressed response keeps its strong ETag")
}

func TestWriter_SmallBodiesAreSkipped(t *testing.T) {
	small := `{"ok":true}`
	rec, res := respond(t, testPolicy(nil), http.MethodGet, "gzip", jsonHandler(small, true, nil))
	assert.Empty(t, rec.Header().Get("Content-Encoding"))
	assert.Equal(t, small, rec.Body.String())
	assert.Equal(t, SkipTooSmall, res.SkipReason)

	rec, res = respond(t, testPolicy(func(c *config.RouteCompression) { c.MinSizeBytes = 0 }), http.MethodGet, "gzip", jsonHandler(small, true, nil))
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"), "min_size_bytes 0 compresses everything")
	assert.True(t, res.Compressed())
}

func TestWriter_UnknownLengthIsBufferedUpToTheThreshold(t *testing.T) {
	// Written in small pieces, without a Content-Length: held back until
	// 1024 bytes have arrived, then compressed.
	rec, res := respond(t, testPolicy(nil), http.MethodGet, "gzip", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		for i := 0; i < len(jsonBody); i += 100 {
			_, _ = w.Write([]byte(jsonBody[i:min(i+100, len(jsonBody))]))
		}
	})
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"))
	assert.Equal(t, jsonBody, string(decode(t, "gzip", rec.Body.Bytes())))
	assert.EqualValues(t, len(jsonBody), res.BytesIn)

	// A small body of unknown length ends before the threshold: sent as
	// it is once the handler is done.
	rec, res = respond(t, testPolicy(nil), http.MethodGet, "gzip", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"a":`))
		_, _ = w.Write([]byte(`1}`))
	})
	assert.Empty(t, rec.Header().Get("Content-Encoding"))
	assert.Equal(t, `{"a":1}`, rec.Body.String())
	assert.Equal(t, SkipTooSmall, res.SkipReason)

	// One large write past the threshold isn't copied into the buffer.
	rec, _ = respond(t, testPolicy(nil), http.MethodGet, "br", jsonHandler(jsonBody, false, nil))
	assert.Equal(t, "br", rec.Header().Get("Content-Encoding"))
	assert.Equal(t, jsonBody, string(decode(t, "br", rec.Body.Bytes())))
}

func TestWriter_FlushBeforeTheBodyDoesNotEndBuffering(t *testing.T) {
	// httputil.ReverseProxy flushes the headers of every response of
	// unknown length before copying its body.
	rec, res := respond(t, testPolicy(nil), http.MethodGet, "gzip", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = w.Write([]byte(jsonBody))
		w.(http.Flusher).Flush()
	})
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"))
	assert.Equal(t, jsonBody, string(decode(t, "gzip", rec.Body.Bytes())))
	assert.True(t, res.Compressed())

	// Once part of the body is held back, a flush still means a stream.
	_, res = respond(t, testPolicy(nil), http.MethodGet, "gzip", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.(http.Flusher).Flush()
		_, _ = w.Write([]byte(`{"tick":1}`))
		w.(http.Flusher).Flush()
		_, _ = w.Write([]byte(jsonBody))
	})
	assert.Equal(t, SkipStreaming, res.SkipReason)
}

func TestWriter_BufferedStatusIsKept(t *testing.T) {
	rec, _ := respond(t, testPolicy(nil), http.MethodGet, "gzip", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":1}`))
	})
	assert.Equal(t, http.StatusCreated, rec.Code)
	assert.Equal(t, `{"id":1}`, rec.Body.String())
}

func TestWriter_ContentTypes(t *testing.T) {
	cases := []struct {
		contentType string
		compressed  bool
	}{
		{"application/json", true},
		{"application/problem+json", true},
		{"application/vnd.api+json; charset=utf-8", true},
		{"text/html; charset=utf-8", true},
		{"text/css", true},
		{"application/javascript", true},
		{"application/xml", true},
		{"application/atom+xml", true},
		{"image/svg+xml", true},
		{"image/png", false},
		{"image/jpeg", false},
		{"video/mp4", false},
		{"audio/mpeg", false},
		{"application/zip", false},
		{"application/gzip", false},
		{"font/woff2", false},
		{"application/octet-stream", false},
		{"", false},
		{"not a type", false},
	}
	for _, tc := range cases {
		rec, res := respond(t, testPolicy(nil), http.MethodGet, "gzip", func(w http.ResponseWriter, _ *http.Request) {
			if tc.contentType != "" {
				w.Header().Set("Content-Type", tc.contentType)
			}
			_, _ = w.Write([]byte(jsonBody))
		})
		if tc.compressed {
			assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"), tc.contentType)
		} else {
			assert.Empty(t, rec.Header().Get("Content-Encoding"), tc.contentType)
			assert.Equal(t, SkipType, res.SkipReason, tc.contentType)
			assert.Equal(t, jsonBody, rec.Body.String())
		}
	}
}

func TestWriter_AlreadyCompressedTypesStaySkippedWhateverTheAllowlist(t *testing.T) {
	p := testPolicy(func(c *config.RouteCompression) { c.ContentTypes = []string{"image/*", "application/*"} })
	for _, ct := range []string{"image/webp", "application/zip", "application/grpc"} {
		rec, res := respond(t, p, http.MethodGet, "gzip", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", ct)
			_, _ = w.Write([]byte(jsonBody))
		})
		assert.Empty(t, rec.Header().Get("Content-Encoding"), ct)
		assert.Equal(t, SkipType, res.SkipReason, ct)
	}
}

func TestWriter_AlreadyEncodedResponsesPassThrough(t *testing.T) {
	rec, res := respond(t, testPolicy(nil), http.MethodGet, "gzip, br",
		jsonHandler(jsonBody, true, http.Header{"Content-Encoding": {"br"}, "Etag": {`"v1"`}}))
	assert.Equal(t, "br", rec.Header().Get("Content-Encoding"), "never encoded twice")
	assert.Equal(t, jsonBody, rec.Body.String(), "passed through untouched")
	assert.Equal(t, `"v1"`, rec.Header().Get("ETag"))
	assert.Equal(t, strconv.Itoa(len(jsonBody)), rec.Header().Get("Content-Length"))
	assert.Equal(t, SkipAlreadyEncoded, res.SkipReason)

	rec, _ = respond(t, testPolicy(nil), http.MethodGet, "gzip", jsonHandler(jsonBody, true, http.Header{"Content-Encoding": {"identity"}}))
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"), "identity isn't an encoding")
}

func TestWriter_NoTransform(t *testing.T) {
	rec, res := respond(t, testPolicy(nil), http.MethodGet, "gzip",
		jsonHandler(jsonBody, true, http.Header{"Cache-Control": {"public, No-Transform"}}))
	assert.Empty(t, rec.Header().Get("Content-Encoding"))
	assert.Equal(t, SkipNoTransform, res.SkipReason)
	assert.Equal(t, jsonBody, rec.Body.String())
}

func TestWriter_PartialContent(t *testing.T) {
	rec, res := respond(t, testPolicy(nil), http.MethodGet, "gzip", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Range", "bytes 0-2047/8192")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte(jsonBody[:2048]))
	})
	assert.Equal(t, http.StatusPartialContent, rec.Code)
	assert.Empty(t, rec.Header().Get("Content-Encoding"))
	assert.Equal(t, SkipRange, res.SkipReason)
	assert.Equal(t, jsonBody[:2048], rec.Body.String())
}

func TestWriter_HeadRequests(t *testing.T) {
	rec, res := respond(t, testPolicy(nil), http.MethodHead, "gzip", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "4096")
		w.WriteHeader(http.StatusOK)
	})
	assert.Empty(t, rec.Header().Get("Content-Encoding"))
	assert.Equal(t, "4096", rec.Header().Get("Content-Length"))
	assert.Equal(t, SkipNoBody, res.SkipReason)
}

func TestWriter_NotModified(t *testing.T) {
	rec, res := respond(t, testPolicy(nil), http.MethodGet, "gzip", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Etag", `"v1"`)
		w.WriteHeader(http.StatusNotModified)
	})
	assert.Equal(t, http.StatusNotModified, rec.Code)
	assert.Empty(t, rec.Header().Get("Content-Encoding"))
	assert.Empty(t, rec.Body.String())
	assert.Equal(t, `W/"v1"`, rec.Header().Get("ETag"), "matches the weak validator a compressed copy carries")
	assert.Equal(t, "Accept-Encoding", rec.Header().Get("Vary"))
	assert.Equal(t, SkipNoBody, res.SkipReason)

	rec, _ = respond(t, testPolicy(nil), http.MethodGet, "-", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Etag", `"v1"`)
		w.WriteHeader(http.StatusNotModified)
	})
	assert.Equal(t, `"v1"`, rec.Header().Get("ETag"), "a client that never gets compressed copies keeps the strong one")
}

func TestWriter_NoContent(t *testing.T) {
	rec, res := respond(t, testPolicy(nil), http.MethodGet, "gzip", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	assert.Equal(t, http.StatusNoContent, rec.Code)
	assert.Empty(t, rec.Header().Get("Content-Encoding"))
	assert.Equal(t, SkipNoBody, res.SkipReason)
}

func TestWriter_InformationalResponsesWaitForTheFinalOne(t *testing.T) {
	// httptest.ResponseRecorder can't record a 1xx; a real server can.
	p := testPolicy(nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cw := p.NewWriter(w, r)
		defer func() { _ = cw.Close() }()
		cw.Header().Set("Link", "</style.css>; rel=preload")
		cw.WriteHeader(http.StatusEarlyHints)
		cw.Header().Set("Content-Type", "application/json")
		_, _ = cw.Write([]byte(jsonBody))
	}))
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := http.DefaultTransport.RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "gzip", resp.Header.Get("Content-Encoding"), "decided on the final response")
}

func TestWriter_ImplicitStatusAndNoWrites(t *testing.T) {
	rec, res := respond(t, testPolicy(nil), http.MethodGet, "gzip", func(http.ResponseWriter, *http.Request) {})
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, rec.Body.String())
	assert.False(t, res.Compressed())
}

func TestWriter_DiscardWritesNothing(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	cw := testPolicy(nil).NewWriter(rec, req)
	cw.Header().Set("Content-Type", "application/json")
	_, _ = cw.Write([]byte(jsonBody))
	before := rec.Body.Len()
	cw.Discard()
	require.NoError(t, cw.Close())
	assert.Equal(t, before, rec.Body.Len(), "no gzip trailer after a discard")
}
