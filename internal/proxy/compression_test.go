package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"gatekeeper/internal/cache"
	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/ratelimiter/store"
	"gatekeeper/internal/tracing"
)

// jsonPayload is a few KiB of repetitive JSON, well over the default
// minimum size and very compressible.
var jsonPayload = "[" + strings.TrimSuffix(strings.Repeat(`{"id":42,"name":"widget","tags":["red","blue"],"price":9.99},`, 80), ",") + "]"

// compBackend is a backend that records the Accept-Encoding and the
// body of every request it gets and answers with respond (by default
// jsonPayload as application/json); the first failFirst requests get a
// 503 instead.
type compBackend struct {
	srv       *httptest.Server
	calls     atomic.Int32
	failFirst int32

	mu        sync.Mutex
	encodings []string
	bodies    []string
	codings   []string
}

func newCompBackend(t *testing.T, respond http.HandlerFunc) *compBackend {
	t.Helper()
	if respond == nil {
		respond = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, jsonPayload)
		}
	}
	b := &compBackend{}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		b.mu.Lock()
		b.encodings = append(b.encodings, r.Header.Get("Accept-Encoding"))
		b.bodies = append(b.bodies, string(body))
		b.codings = append(b.codings, r.Header.Get("Content-Encoding"))
		b.mu.Unlock()
		if b.calls.Add(1) <= b.failFirst {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		respond(w, r)
	}))
	t.Cleanup(b.srv.Close)
	return b
}

// sawEncodings is the Accept-Encoding of each request the backend got.
func (b *compBackend) sawEncodings() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.encodings...)
}

// compRoute is a "/" route to target that compresses responses with
// the defaults the config loader would apply.
func compRoute(target string) config.Route {
	return config.Route{PathPrefix: "/", Target: target, Compression: &config.RouteCompression{
		Enabled:              true,
		Algorithms:           []string{config.CompressionBrotli, config.CompressionGzip},
		MinSizeBytes:         config.DefaultCompressionMinSizeBytes,
		ContentTypes:         config.DefaultCompressionContentTypes,
		MaxDecompressedBytes: config.DefaultCompressionMaxDecompressedBytes,
	}}
}

func newCompRouter(t *testing.T, pc config.ProxyConfig, m *metrics.Metrics, c *cache.Cache, routes ...config.Route) *Router {
	t.Helper()
	router, err := NewRouter(routes, pc, m, c)
	require.NoError(t, err)
	t.Cleanup(router.Close)
	return router
}

// compGet sends a GET for path with the given Accept-Encoding (none if
// empty), plus any extra header pairs.
func compGet(router http.Handler, path, acceptEncoding string, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if acceptEncoding != "" {
		req.Header.Set("Accept-Encoding", acceptEncoding)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// decode undoes the response's Content-Encoding.
func decode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var r io.Reader
	switch ce := rec.Header().Get("Content-Encoding"); ce {
	case "":
		return rec.Body.String()
	case "gzip":
		zr, err := gzip.NewReader(rec.Body)
		require.NoError(t, err)
		r = zr
	case "br":
		r = brotli.NewReader(rec.Body)
	default:
		t.Fatalf("unexpected Content-Encoding %q", ce)
	}
	out, err := io.ReadAll(r)
	require.NoError(t, err)
	return string(out)
}

func gzipped(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, err := io.WriteString(zw, s)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestCompression_RouterCompressesAndAsksBackendForIdentity(t *testing.T) {
	b := newCompBackend(t, nil)
	router := newCompRouter(t, noRetryProxyConfig(), nil, nil, compRoute(b.srv.URL))

	for _, tc := range []struct{ accept, want string }{
		{"gzip", "gzip"},
		{"br", "br"},
		{"gzip, deflate, br", "br"},
		{"br;q=0.5, gzip", "gzip"},
	} {
		rec := compGet(router, "/items", tc.accept)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, tc.want, rec.Header().Get("Content-Encoding"), tc.accept)
		assert.Contains(t, rec.Header().Values("Vary"), "Accept-Encoding")
		assert.Empty(t, rec.Header().Get("Content-Length"))
		assert.Less(t, rec.Body.Len(), len(jsonPayload))
		assert.Equal(t, jsonPayload, decode(t, rec))
	}
	for _, ae := range b.sawEncodings() {
		assert.Equal(t, "identity", ae, "the gateway compresses, so it asks the backend for identity")
	}

	rec := compGet(router, "/items", "")
	assert.Empty(t, rec.Header().Get("Content-Encoding"), "no Accept-Encoding, no compression")
	assert.Equal(t, jsonPayload, rec.Body.String())
}

func TestCompression_RoutesWithoutItAreUnchanged(t *testing.T) {
	encoded := gzipped(t, jsonPayload)
	b := newCompBackend(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(encoded)
			return
		}
		_, _ = io.WriteString(w, jsonPayload)
	})
	router := newCompRouter(t, noRetryProxyConfig(), nil, nil, config.Route{PathPrefix: "/", Target: b.srv.URL})

	rec := compGet(router, "/items", "gzip, br")
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"), "the backend's own encoding passes through")
	assert.Equal(t, encoded, rec.Body.Bytes(), "byte for byte")
	assert.Empty(t, rec.Header().Values("Vary"))

	rec = compGet(router, "/items", "br")
	assert.Empty(t, rec.Header().Get("Content-Encoding"))
	assert.Equal(t, jsonPayload, rec.Body.String())
	assert.Empty(t, rec.Header().Values("Vary"))

	assert.Equal(t, []string{"gzip, br", "br"}, b.sawEncodings(), "Accept-Encoding is forwarded as the client sent it")
}

func TestCompression_CachedResponsesReachEachClientInItsOwnEncoding(t *testing.T) {
	b := newCompBackend(t, nil)
	rt := compRoute(b.srv.URL)
	rt.Cache = config.RouteCache{Enabled: boolPtr(true), TTL: config.Duration{Duration: time.Minute}}
	st := store.NewMemoryStore()
	t.Cleanup(func() { st.Close() })
	router := newCompRouter(t, noRetryProxyConfig(), nil, cache.New(st), rt)

	rec := compGet(router, "/items", "gzip")
	assert.Equal(t, "MISS", rec.Header().Get("X-Cache"))
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"))
	assert.Equal(t, jsonPayload, decode(t, rec))

	rec = compGet(router, "/items", "")
	assert.Equal(t, "HIT", rec.Header().Get("X-Cache"))
	assert.Empty(t, rec.Header().Get("Content-Encoding"), "a client without gzip never gets the gzip client's bytes")
	assert.Equal(t, jsonPayload, rec.Body.String())

	rec = compGet(router, "/items", "br")
	assert.Equal(t, "HIT", rec.Header().Get("X-Cache"))
	assert.Equal(t, "br", rec.Header().Get("Content-Encoding"))
	assert.Equal(t, jsonPayload, decode(t, rec))
	assert.Contains(t, rec.Header().Values("Vary"), "Accept-Encoding")

	assert.Equal(t, int32(1), b.calls.Load(), "one uncompressed entry serves every encoding")
}

func TestCompression_EncodedBackendResponsesAreNotCached(t *testing.T) {
	encoded := gzipped(t, jsonPayload)
	b := newCompBackend(t, func(w http.ResponseWriter, _ *http.Request) {
		// A backend that ignores Accept-Encoding: identity.
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(encoded)
	})
	rt := compRoute(b.srv.URL)
	rt.Cache = config.RouteCache{Enabled: boolPtr(true), TTL: config.Duration{Duration: time.Minute}}
	st := store.NewMemoryStore()
	t.Cleanup(func() { st.Close() })
	router := newCompRouter(t, noRetryProxyConfig(), nil, cache.New(st), rt)

	for range 2 {
		rec := compGet(router, "/items", "gzip")
		assert.Equal(t, "MISS", rec.Header().Get("X-Cache"))
		assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"), "already encoded: passed through, not compressed twice")
		assert.Equal(t, encoded, rec.Body.Bytes())
	}
	assert.Equal(t, int32(2), b.calls.Load(), "an encoded response is never stored")
}

func TestCompression_HappensAfterResponseTransforms(t *testing.T) {
	b := newCompBackend(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, jsonPayload)
	})
	rt := compRoute(b.srv.URL)
	rt.Transform.Response = config.ResponseTransform{
		SetHeaders: map[string]string{"Content-Type": "application/json"},
		AddHeaders: map[string]string{"X-Transformed": "yes"},
	}
	router := newCompRouter(t, noRetryProxyConfig(), nil, nil, rt)

	rec := compGet(router, "/items", "gzip")
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"), "compressed by the transformed Content-Type")
	assert.Equal(t, "yes", rec.Header().Get("X-Transformed"))
	assert.Equal(t, jsonPayload, decode(t, rec))
}

func TestCompression_RetriedAttemptsNeverReachTheClient(t *testing.T) {
	b := newCompBackend(t, nil)
	b.failFirst = 2
	router := newCompRouter(t, fastRetryProxyConfig(3), nil, nil, compRoute(b.srv.URL))

	rec := compGet(router, "/items", "gzip")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"))
	assert.Equal(t, jsonPayload, decode(t, rec), "only the final attempt is compressed")
	assert.Equal(t, int32(3), b.calls.Load())
}

func TestCompression_FaultInjection(t *testing.T) {
	b := newCompBackend(t, nil)

	abort := compRoute(b.srv.URL)
	abort.FaultInjection = &config.RouteFaultConfig{Enabled: true, Abort: &config.FaultAbort{Percentage: 100, Status: http.StatusServiceUnavailable}}
	router := faultRouter(t, []config.Route{abort}, noRetryProxyConfig(), nil, nil)
	rec := compGet(router, "/items", "gzip")
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Empty(t, rec.Header().Get("Content-Encoding"), "a short abort body isn't worth compressing")
	assert.Zero(t, b.calls.Load())

	reset := compRoute(b.srv.URL)
	reset.FaultInjection = &config.RouteFaultConfig{Enabled: true, ConnectionReset: &config.FaultReset{Percentage: 100}}
	router = faultRouter(t, []config.Route{reset}, noRetryProxyConfig(), nil, nil)
	require.Error(t, resetFrom(t, router, "/items"), "the reset still reaches the client through the compressor")
}

func TestCompression_TrafficSplitVariantsAreCompressed(t *testing.T) {
	stable, canary := newVariantBackend(t, "stable"), newVariantBackend(t, "canary")
	rt := splitRoute(stable, canary, 50)
	rt.Compression = compRoute("").Compression
	rt.Compression.MinSizeBytes = 0
	router := newSplitRouter(t, 0, rt)

	for _, variant := range []string{"stable", "canary"} {
		ip := clientOn(t, router, variant)
		rec := from(router, ip, "/api", http.Header{"Accept-Encoding": {"gzip"}})
		assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"))
		assert.Equal(t, variant, decode(t, rec))
	}
}

func TestCompression_WebSocketsAreNotCompressed(t *testing.T) {
	srv, handshakes := wsVariantBackend(t)
	router := newCompRouter(t, noRetryProxyConfig(), nil, nil, compRoute(srv.URL))
	gw := gatewayFor(t, router)

	c := dialOK(t, "ws"+strings.TrimPrefix(gw.URL, "http")+"/ws", http.Header{"Accept-Encoding": {"gzip, br"}})
	roundTrip(t, c, strings.Repeat("hello ", 500))
	assert.Equal(t, int32(1), handshakes.Load())
}

func TestCompression_ExemptRequestsGetTheirOwnWriter(t *testing.T) {
	b := newCompBackend(t, nil)
	router := newCompRouter(t, noRetryProxyConfig(), nil, nil, compRoute(b.srv.URL))
	router.metricsPath = "/metrics"
	rt := &router.routes[0]

	for name, req := range map[string]*http.Request{
		"websocket": withHeaders(httptest.NewRequest(http.MethodGet, "/ws", nil), "Connection", "Upgrade", "Upgrade", "websocket"),
		"grpc":      grpcRequest(),
		"metrics":   httptest.NewRequest(http.MethodGet, "/metrics", nil),
		"health":    httptest.NewRequest(http.MethodGet, "/healthz", nil),
		"ready":     httptest.NewRequest(http.MethodGet, "/readyz", nil),
	} {
		rec := httptest.NewRecorder()
		cw, w := router.compressWriter(rt, rec, req)
		assert.Nil(t, cw, name)
		assert.Same(t, rec, w, name)
	}

	cw, _ := router.compressWriter(rt, httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/items", nil))
	assert.NotNil(t, cw, "an ordinary request is wrapped")

	for _, path := range []string{"/healthz", "/metrics"} {
		rec := compGet(router, path, "gzip")
		assert.Empty(t, rec.Header().Get("Content-Encoding"), path)
		assert.Equal(t, jsonPayload, rec.Body.String(), path)
	}
}

func grpcRequest() *http.Request {
	req := withHeaders(httptest.NewRequest(http.MethodPost, "/svc.Echo/Say", nil), "Content-Type", "application/grpc")
	req.ProtoMajor, req.ProtoMinor = 2, 0
	return req
}

func withHeaders(req *http.Request, pairs ...string) *http.Request {
	for i := 0; i+1 < len(pairs); i += 2 {
		req.Header.Set(pairs[i], pairs[i+1])
	}
	return req
}

// spanAttrs serves req through router inside a server span and returns
// the attributes the span ended with.
func spanAttrs(t *testing.T, router http.Handler, acceptEncoding string) map[attribute.Key]string {
	t.Helper()
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	ctx, span := tp.Tracer("test").Start(context.Background(), "server")
	req := httptest.NewRequest(http.MethodGet, "/items", nil).WithContext(ctx)
	if acceptEncoding != "" {
		req.Header.Set("Accept-Encoding", acceptEncoding)
	}
	router.ServeHTTP(httptest.NewRecorder(), req)
	span.End()

	attrs := map[attribute.Key]string{}
	for _, s := range sr.Ended() {
		if s.Name() != "server" {
			continue // the proxy's own client spans
		}
		for _, a := range s.Attributes() {
			attrs[a.Key] = a.Value.Emit()
		}
		return attrs
	}
	t.Fatal("no server span")
	return nil
}

func TestCompression_MetricsAndSpanAttributes(t *testing.T) {
	b := newCompBackend(t, nil)
	m := metrics.New()
	router := newCompRouter(t, noRetryProxyConfig(), m, nil, compRoute(b.srv.URL))

	attrs := spanAttrs(t, router, "gzip")
	assert.Equal(t, "true", attrs[tracing.AttrResponseCompressed])
	assert.Equal(t, "gzip", attrs[tracing.AttrResponseEncoding])
	assert.NotContains(t, attrs, tracing.AttrCompressionSkip)

	attrs = spanAttrs(t, router, "")
	assert.Equal(t, "false", attrs[tracing.AttrResponseCompressed])
	assert.Equal(t, "identity", attrs[tracing.AttrResponseEncoding])
	assert.Equal(t, "client_no_support", attrs[tracing.AttrCompressionSkip])

	assert.Equal(t, 1.0, testutil.ToFloat64(m.CompressionResponses.WithLabelValues("/", "gzip")))
	assert.Equal(t, float64(len(jsonPayload)), testutil.ToFloat64(m.CompressionBytesIn.WithLabelValues("/", "gzip")))
	out := testutil.ToFloat64(m.CompressionBytesOut.WithLabelValues("/", "gzip"))
	assert.Greater(t, out, 0.0)
	assert.Less(t, out, float64(len(jsonPayload)))
	assert.Equal(t, 1, testutil.CollectAndCount(m.CompressionRatio))
	assert.Equal(t, 1, testutil.CollectAndCount(m.CompressionDuration))
	assert.Equal(t, 1.0, testutil.ToFloat64(m.CompressionSkipped.WithLabelValues("/", "client_no_support")))
}

func TestCompression_RoutesWithoutItRecordNothing(t *testing.T) {
	b := newCompBackend(t, nil)
	m := metrics.New()
	router := newCompRouter(t, noRetryProxyConfig(), m, nil, config.Route{PathPrefix: "/", Target: b.srv.URL})

	attrs := spanAttrs(t, router, "gzip")
	assert.NotContains(t, attrs, tracing.AttrResponseCompressed)
	assert.NotContains(t, attrs, tracing.AttrResponseEncoding)
	assert.Zero(t, testutil.CollectAndCount(m.CompressionResponses))
	assert.Zero(t, testutil.CollectAndCount(m.CompressionSkipped))
}

// inflatingRoute is a "/" route to target that inflates gzip request
// bodies up to maxBytes, and doesn't compress responses.
func inflatingRoute(target string, maxBytes int64) config.Route {
	return config.Route{PathPrefix: "/", Target: target, Compression: &config.RouteCompression{
		DecompressRequests:   true,
		MaxDecompressedBytes: maxBytes,
	}}
}

// postEncoded POSTs body with the given Content-Encoding.
func postEncoded(router http.Handler, body []byte, encoding string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/items", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", encoding)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestCompression_RequestBodiesAreInflatedBeforeForwarding(t *testing.T) {
	b := newCompBackend(t, nil)
	router := newCompRouter(t, noRetryProxyConfig(), nil, nil, inflatingRoute(b.srv.URL, 1<<20))

	rec := postEncoded(router, gzipped(t, jsonPayload), "gzip")
	assert.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, int32(1), b.calls.Load())
	assert.Equal(t, jsonPayload, b.bodies[0], "the backend gets the inflated body")
	assert.Empty(t, b.codings[0], "and no Content-Encoding")
}

func TestCompression_RequestBodiesThatCannotBeInflatedAreRefused(t *testing.T) {
	b := newCompBackend(t, nil)
	router := newCompRouter(t, noRetryProxyConfig(), nil, nil, inflatingRoute(b.srv.URL, 1024))

	rec := postEncoded(router, []byte("compressed some other way"), "br")
	assert.Equal(t, http.StatusUnsupportedMediaType, rec.Code)
	assert.Equal(t, "gzip", rec.Header().Get("Accept-Encoding"), "names the encoding it accepts")

	rec = postEncoded(router, gzipped(t, jsonPayload), "gzip")
	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code, "inflates past max_decompressed_bytes")

	bomb := gzipped(t, strings.Repeat("\x00", 64<<20))
	assert.Less(t, len(bomb), 1<<20, "a few KiB that inflate to 64 MiB")
	rec = postEncoded(router, bomb, "gzip")
	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)

	rec = postEncoded(router, []byte("not gzip at all"), "gzip")
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	assert.Zero(t, b.calls.Load(), "nothing refused reached the backend")
}

func TestCompression_RequestBodiesPassThroughWithoutDecompressRequests(t *testing.T) {
	b := newCompBackend(t, nil)
	router := newCompRouter(t, noRetryProxyConfig(), nil, nil, compRoute(b.srv.URL))

	body := gzipped(t, jsonPayload)
	rec := postEncoded(router, body, "gzip")
	assert.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, int32(1), b.calls.Load())
	assert.Equal(t, string(body), b.bodies[0], "forwarded as sent")
	assert.Equal(t, "gzip", b.codings[0])
}

func TestCompression_ValidationSeesTheInflatedBody(t *testing.T) {
	b := newRecordingBackend(t)
	rt := validated(b.srv.URL, writeOrdersSpec(t), config.RouteValidation{})
	rt.Compression = &config.RouteCompression{DecompressRequests: true, MaxDecompressedBytes: 1 << 20}
	router, _ := validationRouter(t, []config.Route{rt}, noRetryProxyConfig(), nil, nil)

	rec := send(router, http.MethodPost, "/orders", string(gzipped(t, invalidOrder)), "X-Tenant", "acme", "Content-Encoding", "gzip")
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "body", errorReason(t, rec), "the inflated body was validated, and found invalid")

	rec = send(router, http.MethodPost, "/orders", string(gzipped(t, validOrder)), "X-Tenant", "acme", "Content-Encoding", "gzip")
	assert.Equal(t, http.StatusOK, rec.Code)
	got := b.requests()
	require.Len(t, got, 1)
	assert.Equal(t, validOrder, got[0].body)
	assert.EqualValues(t, len(validOrder), got[0].contentLength)
	assert.Empty(t, got[0].header.Get("Content-Encoding"))
}
