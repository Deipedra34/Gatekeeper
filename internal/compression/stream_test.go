package compression

import (
	"bufio"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

// streamServer serves handler behind a compressing writer on a real
// server, so flushing reaches the client over a real connection. Every
// goroutine the test starts must be gone once it's over.
func streamServer(t *testing.T, p *Policy, handler func(w http.ResponseWriter, results chan<- Result)) (*httptest.Server, <-chan Result) {
	t.Helper()
	ignore := goleak.IgnoreCurrent()
	results := make(chan Result, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cw := p.NewWriter(w, r)
		handler(cw, results)
		_ = cw.Close()
		results <- cw.Result()
	}))
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
		http.DefaultTransport.(*http.Transport).CloseIdleConnections()
		goleak.VerifyNone(t, ignore)
	})
	return srv, results
}

// get requests the server's root with Accept-Encoding, without the
// transport's own transparent gzip handling.
func get(t *testing.T, srv *httptest.Server, acceptEncoding string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	req.Header.Set("Accept-Encoding", acceptEncoding)
	resp, err := (&http.Transport{DisableCompression: true}).RoundTrip(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// readLine reads one line, failing the test if it doesn't arrive within
// a few seconds: a flush that didn't reach the client would hang here.
func readLine(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	line := make(chan string, 1)
	go func() {
		s, _ := r.ReadString('\n')
		line <- s
	}()
	select {
	case s := <-line:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("the flushed data never reached the client")
		return ""
	}
}

func TestStream_ServerSentEventsFlushUncompressed(t *testing.T) {
	release := make(chan struct{})
	srv, results := streamServer(t, testPolicy(nil), func(w http.ResponseWriter, _ chan<- Result) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release // the client must see the first event while the stream is still open
		_, _ = io.WriteString(w, "data: second\n\n")
	})

	resp := get(t, srv, "gzip, br")
	assert.Empty(t, resp.Header.Get("Content-Encoding"), "Server-Sent Events are never compressed")
	r := bufio.NewReader(resp.Body)
	assert.Equal(t, "data: first\n", readLine(t, r))
	close(release)
	_, _ = io.ReadAll(r)
	assert.Equal(t, SkipStreaming, (<-results).SkipReason)
}

func TestStream_FlushBeforeTheThresholdStreamsUncompressed(t *testing.T) {
	release := make(chan struct{})
	srv, results := streamServer(t, testPolicy(nil), func(w http.ResponseWriter, _ chan<- Result) {
		w.Header().Set("Content-Type", "application/json") // allowlisted, length unknown
		_, _ = io.WriteString(w, `{"tick":1}`+"\n")
		w.(http.Flusher).Flush()
		<-release
		for i := 0; i < 200; i++ {
			_, _ = io.WriteString(w, `{"tick":2}`+"\n")
		}
	})

	resp := get(t, srv, "gzip")
	assert.Empty(t, resp.Header.Get("Content-Encoding"), "a stream the backend flushes early isn't held back to compress it")
	r := bufio.NewReader(resp.Body)
	assert.Equal(t, `{"tick":1}`+"\n", readLine(t, r))
	close(release)
	rest, err := io.ReadAll(r)
	require.NoError(t, err)
	assert.Equal(t, 200, strings.Count(string(rest), "tick"))
	assert.Equal(t, SkipStreaming, (<-results).SkipReason)
}

func TestStream_CompressedStreamFlushesPromptly(t *testing.T) {
	for _, algorithm := range []string{"gzip", "br"} {
		t.Run(algorithm, func(t *testing.T) {
			release := make(chan struct{})
			first := strings.Repeat(`{"event":"update","value":42}`, 50) + "\n" // past min_size_bytes
			srv, results := streamServer(t, testPolicy(nil), func(w http.ResponseWriter, _ chan<- Result) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, first)
				w.(http.Flusher).Flush()
				<-release
				_, _ = io.WriteString(w, "last\n")
			})

			resp := get(t, srv, algorithm)
			require.Equal(t, algorithm, resp.Header.Get("Content-Encoding"))
			var body io.Reader
			if algorithm == "gzip" {
				zr, err := gzip.NewReader(resp.Body)
				require.NoError(t, err)
				body = zr
			} else {
				body = brotli.NewReader(resp.Body)
			}
			r := bufio.NewReader(body)
			assert.Equal(t, first, readLine(t, r), "the encoder's flush delivers what was compressed so far")
			close(release)
			assert.Equal(t, "last\n", readLine(t, r))
			res := <-results
			assert.True(t, res.Compressed())
			assert.EqualValues(t, len(first)+len("last\n"), res.BytesIn)
		})
	}
}

func TestStream_FlushThroughResponseController(t *testing.T) {
	release := make(chan struct{})
	srv, results := streamServer(t, testPolicy(nil), func(w http.ResponseWriter, _ chan<- Result) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "hello\n")
		assert.NoError(t, http.NewResponseController(w).Flush())
		<-release
	})
	resp := get(t, srv, "gzip")
	r := bufio.NewReader(resp.Body)
	assert.Equal(t, "hello\n", readLine(t, r))
	close(release)
	_, _ = io.ReadAll(r)
	<-results
}
