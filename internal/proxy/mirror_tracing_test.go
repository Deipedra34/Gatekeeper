package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"gatekeeper/internal/config"
	"gatekeeper/internal/tracing"
)

// tracedRouter serves router behind the gateway's tracing handler,
// recording every span.
func tracedRouter(t *testing.T, router *Router) (http.Handler, *tracetest.SpanRecorder) {
	t.Helper()
	sr := tracetest.NewSpanRecorder()
	p, err := tracing.New(context.Background(), config.TracingConfig{Enabled: true, Exporter: config.TraceExporterStdout},
		nil, tracing.WithSpanProcessor(sr), tracing.WithStdoutWriter(io.Discard))
	require.NoError(t, err)
	t.Cleanup(func() { _ = p.Shutdown(context.Background()) })
	return p.Handler(router, router.RouteLabelFor), sr
}

func spanNamed(spans []sdktrace.ReadOnlySpan, name string) sdktrace.ReadOnlySpan {
	for _, s := range spans {
		if s.Name() == name {
			return s
		}
	}
	return nil
}

func attrsOf(s sdktrace.ReadOnlySpan) map[attribute.Key]string {
	attrs := map[attribute.Key]string{}
	for _, a := range s.Attributes() {
		attrs[a.Key] = a.Value.Emit()
	}
	return attrs
}

func TestMirror_MirrorSpanIsAChildLinkedToTheRequest(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	gate := make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	shadow := newShadowBackend(t, "shadow", func(http.ResponseWriter, *http.Request) { <-gate })
	t.Cleanup(release)
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL())))
	handler, sr := tracedRouter(t, router)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/orders", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	// The request's span ended while the mirrored request is still
	// waiting on the shadow: the mirror is no part of its latency.
	server := spanNamed(sr.Ended(), "GET /")
	require.NotNil(t, server)
	assert.Nil(t, spanNamed(sr.Ended(), tracing.SpanMirror))
	assert.Equal(t, "true", attrsOf(server)[tracing.AttrMirror])
	release()

	require.Eventually(t, func() bool { return spanNamed(sr.Ended(), tracing.SpanMirror) != nil }, 5*time.Second, 2*time.Millisecond)
	span := spanNamed(sr.Ended(), tracing.SpanMirror)
	assert.Equal(t, trace.SpanKindClient, span.SpanKind())
	assert.Equal(t, server.SpanContext().TraceID(), span.SpanContext().TraceID())
	assert.Equal(t, server.SpanContext().SpanID(), span.Parent().SpanID(), "a child of the request's span")
	require.Len(t, span.Links(), 1)
	assert.Equal(t, server.SpanContext().SpanID(), span.Links()[0].SpanContext.SpanID(), "and linked to it")

	attrs := attrsOf(span)
	assert.Equal(t, "true", attrs[tracing.AttrMirror])
	assert.Equal(t, "/", attrs[tracing.AttrHTTPRoute])
	assert.Equal(t, "GET", attrs[tracing.AttrHTTPMethod])
	assert.Equal(t, "success", attrs[tracing.AttrMirrorOutcome])
	assert.Equal(t, shadow.URL(), attrs[tracing.AttrBackend])

	got := shadow.requests()[0]
	assert.Equal(t, attrs[tracing.AttrMirrorID], got.Header.Get("X-Gatekeeper-Mirror-Id"))
	assert.Contains(t, got.Header.Get("Traceparent"), span.SpanContext().SpanID().String(),
		"the shadow joins the trace under the mirror span")
	assert.Contains(t, primary.requests()[0].Header.Get("Traceparent"), server.SpanContext().TraceID().String())
}

func TestMirror_FailedMirrorSpan(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL())))
	handler, sr := tracedRouter(t, router)
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x", nil))

	require.Eventually(t, func() bool { return spanNamed(sr.Ended(), tracing.SpanMirror) != nil }, 5*time.Second, 2*time.Millisecond)
	span := spanNamed(sr.Ended(), tracing.SpanMirror)
	assert.Equal(t, "status", attrsOf(span)[tracing.AttrMirrorOutcome])
	assert.Equal(t, "Error", span.Status().Code.String())

	server := spanNamed(sr.Ended(), "GET /")
	assert.Equal(t, "Unset", server.Status().Code.String(), "the shadow's failure isn't the request's")
}

func TestMirror_UnmirroredRequestSpanHasNoMirrorAttribute(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL())))
	handler, sr := tracedRouter(t, router)
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/x", nil))

	server := spanNamed(sr.Ended(), "POST /")
	require.NotNil(t, server)
	assert.NotContains(t, attrsOf(server), tracing.AttrMirror)
	shadow.never(t, "POST isn't mirrored by default")
	assert.Nil(t, spanNamed(sr.Ended(), tracing.SpanMirror))
}
