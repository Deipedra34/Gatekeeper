package proxy

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/mirror"
)

// compareSection is mirrorSection with compare on, its defaults applied
// the way config.Load would.
func compareSection(target string, c config.MirrorCompare) *config.RouteMirror {
	m := mirrorSection(target)
	c.Enabled = true
	t := true
	if c.Status == nil {
		c.Status = &t
	}
	if c.Body == "" {
		c.Body = config.MirrorCompareBodyExact
	}
	if c.MaxBodyBytes == 0 {
		c.MaxBodyBytes = config.DefaultMirrorCompareMaxBodyBytes
	}
	if c.DiffBufferSize == 0 {
		c.DiffBufferSize = config.DefaultMirrorDiffBufferSize
	}
	if c.LogMismatches == nil {
		c.LogMismatches = &t
	}
	m.Compare = &c
	return m
}

// jsonBackend answers every request with status, headers and body.
func jsonBackend(t *testing.T, name string, status int, body string, headers ...string) *shadowBackend {
	return newShadowBackend(t, name, func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
}

// compared waits until the route has compared n mirrored responses.
func compared(t *testing.T, router *Router, n uint64) (matches, mismatches, skipped uint64) {
	t.Helper()
	state := router.routes[0].mirror.state
	require.Eventually(t, func() bool {
		a, b, c := state.CompareCounts()
		return a+b+c >= n
	}, 5*time.Second, 2*time.Millisecond)
	return state.CompareCounts()
}

func TestMirror_CompareMatch(t *testing.T) {
	checkLeaks(t)
	body := `{"id":1,"name":"widget"}`
	primary := jsonBackend(t, "primary", http.StatusOK, body)
	shadow := jsonBackend(t, "shadow", http.StatusOK, body)
	m := metrics.New()
	router, logs := loggedMirrorRouter(t, m, mirrorRouteTo(primary.URL(), compareSection(shadow.URL(), config.MirrorCompare{})))

	rec := mirrorGet(router, "/items/1")
	require.Equal(t, body, rec.Body.String(), "the client gets the primary's body, all of it")
	matches, mismatches, _ := compared(t, router, 1)
	assert.Equal(t, uint64(1), matches)
	assert.Zero(t, mismatches)
	assert.Empty(t, router.routes[0].mirror.state.Diffs().Snapshot())
	assert.Equal(t, 1.0, testutil.ToFloat64(m.MirrorCompare.WithLabelValues("/", "match")))
	assert.Equal(t, 1, testutil.CollectAndCount(m.MirrorLatencyDifference))
	assert.Empty(t, logs.String())
}

func TestMirror_CompareMismatchIsRecordedRedacted(t *testing.T) {
	checkLeaks(t)
	primary := jsonBackend(t, "primary", http.StatusOK, `{"id":1,"ts":"2026-01-01","owner":{"email":"a@example.com"}}`,
		"X-Version", "1", "Set-Cookie", "session=primary-secret")
	shadow := jsonBackend(t, "shadow", http.StatusCreated, `{"owner":{"email":"b@example.com"},"ts":"2026-02-02","id":1}`,
		"X-Version", "2", "Set-Cookie", "session=shadow-secret")
	m := metrics.New()
	section := compareSection(shadow.URL(), config.MirrorCompare{
		Headers: []string{"X-Version", "Set-Cookie"}, Body: config.MirrorCompareBodyJSON, IgnoreFields: []string{"ts"},
	})
	router, logs := loggedMirrorRouter(t, m, mirrorRouteTo(primary.URL(), section))

	token := "abcdefghijklmnopqrstuvwxyz0123456789"
	rec := mirrorGet(router, "/users/"+token+"/orders?api_key=query-secret", "Authorization", "Bearer client-secret")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "session=primary-secret", rec.Header().Get("Set-Cookie"), "the client's response is the primary's")

	_, mismatches, _ := compared(t, router, 1)
	require.Equal(t, uint64(1), mismatches)
	diffs := router.routes[0].mirror.state.Diffs().Snapshot()
	require.Len(t, diffs, 1)
	d := diffs[0]
	assert.Equal(t, []string{mirror.ReasonBody, mirror.ReasonHeader, mirror.ReasonStatus}, d.Reasons)
	assert.Equal(t, mirror.StatusPair{Primary: 200, Mirror: 201}, d.Status)
	assert.Equal(t, []string{"owner.email"}, d.Fields, "ts is ignored, key order doesn't matter")
	assert.Equal(t, "/", d.Route)
	assert.Equal(t, shadow.URL(), d.Backend)
	assert.Regexp(t, hex32, d.MirrorID)
	assert.Equal(t, "/users/[REDACTED]/orders", d.Path)
	for _, h := range d.Headers {
		if h.Name == "Set-Cookie" {
			assert.Equal(t, mirror.Redacted, h.Primary)
			assert.Equal(t, mirror.Redacted, h.Mirror)
		}
	}

	record, err := json.Marshal(d)
	require.NoError(t, err)
	for _, secret := range []string{"primary-secret", "shadow-secret", "query-secret", "client-secret", token, "a@example.com", "b@example.com"} {
		assert.NotContains(t, string(record), secret)
		assert.NotContains(t, logs.String(), secret)
	}
	assert.Contains(t, logs.String(), "mirror: mismatch on route /, backend "+shadow.URL()+": GET /users/[REDACTED]/orders reasons=body,header,status status=200/201")

	assert.Equal(t, 1.0, testutil.ToFloat64(m.MirrorCompare.WithLabelValues("/", "mismatch")))
	for _, reason := range []string{"body", "header", "status"} {
		assert.Equal(t, 1.0, testutil.ToFloat64(m.MirrorMismatches.WithLabelValues("/", reason)), reason)
	}
}

func TestMirror_CompareTheBodyTheClientGot(t *testing.T) {
	checkLeaks(t)
	big := strings.Repeat("x", 200)
	primary := jsonBackend(t, "primary", http.StatusOK, big)
	shadow := jsonBackend(t, "shadow", http.StatusOK, big[:199]+"y")
	router, _ := loggedMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), compareSection(shadow.URL(), config.MirrorCompare{MaxBodyBytes: 100})))

	assert.Equal(t, big, mirrorGet(router, "/x").Body.String(), "a capture cap never shortens the client's response")
	_, _, skipped := compared(t, router, 1)
	assert.Equal(t, uint64(1), skipped, "bodies past compare.max_body_bytes aren't compared")
}

func TestMirror_CompareGzipBodies(t *testing.T) {
	checkLeaks(t)
	gz := func(s string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			_, _ = io.WriteString(zw, s)
			_ = zw.Close()
		}
	}
	primary := newShadowBackend(t, "primary", gz(`{"a":1}`))
	shadow := newShadowBackend(t, "shadow", gz(`{"a":1}`))
	router, _ := loggedMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), compareSection(shadow.URL(), config.MirrorCompare{})))
	mirrorGet(router, "/x", "Accept-Encoding", "gzip")
	matches, _, _ := compared(t, router, 1)
	assert.Equal(t, uint64(1), matches)
}

func TestMirror_MismatchLogsAreRateLimitedAndCanBeOff(t *testing.T) {
	checkLeaks(t)
	primary := jsonBackend(t, "primary", http.StatusOK, `{"v":1}`)
	shadow := jsonBackend(t, "shadow", http.StatusOK, `{"v":2}`)
	router, logs := loggedMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), compareSection(shadow.URL(), config.MirrorCompare{})))
	for range 20 {
		mirrorGet(router, "/x")
	}
	_, mismatches, _ := compared(t, router, 20)
	assert.Equal(t, uint64(20), mismatches)
	assert.LessOrEqual(t, strings.Count(logs.String(), "mirror: mismatch"), 6, "a burst of mismatches logs a few lines, not one each")
	assert.Len(t, router.routes[0].mirror.state.Diffs().Snapshot(), 20, "every one is in the buffer")

	off := false
	router, logs = loggedMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), compareSection(shadow.URL(), config.MirrorCompare{LogMismatches: &off})))
	mirrorGet(router, "/x")
	compared(t, router, 1)
	assert.Empty(t, logs.String())
}

func TestMirror_DiffBufferIsBounded(t *testing.T) {
	checkLeaks(t)
	primary := jsonBackend(t, "primary", http.StatusOK, `{"v":1}`)
	shadow := jsonBackend(t, "shadow", http.StatusOK, `{"v":2}`)
	router, _ := loggedMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), compareSection(shadow.URL(), config.MirrorCompare{DiffBufferSize: 3})))
	for i := range 5 {
		mirrorGet(router, "/n/"+string(rune('a'+i)))
		compared(t, router, uint64(i+1))
	}
	diffs := router.routes[0].mirror.state.Diffs()
	got := diffs.Snapshot()
	require.Len(t, got, 3)
	assert.Equal(t, "/n/e", got[0].Path, "newest first")
	assert.Equal(t, "/n/c", got[2].Path)
	assert.Equal(t, uint64(5), diffs.Total())
}

func TestMirror_NoComparerWithoutCompare(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL())))
	assert.Nil(t, router.routes[0].mirror.comparer)
	assert.Nil(t, router.routes[0].mirror.state.Diffs())
}
