package proxy

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
	"gatekeeper/internal/middleware"
)

// post sends a POST of body through router.
func post(router http.Handler, path, body string, headers ...string) *httptest.ResponseRecorder {
	return serveMirror(router, withHeaders(httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)), headers...))
}

func unsafeSection(target string) *config.RouteMirror {
	m := mirrorSection(target)
	m.Methods = []string{"GET", "POST", "PUT"}
	m.AllowUnsafeMethods = true
	return m
}

func TestMirror_BodyIsClonedAndThePrimaryBodyIntact(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), unsafeSection(shadow.URL())))

	body := `{"item":"widget","qty":3}`
	rec := post(router, "/orders?ref=7", body, "Content-Type", "application/json")
	require.Equal(t, http.StatusOK, rec.Code)

	got := shadow.waitFor(t, 1)[0]
	assert.Equal(t, http.MethodPost, got.Method)
	assert.Equal(t, "/orders", got.Path)
	assert.Equal(t, "ref=7", got.RawQuery)
	assert.Equal(t, body, got.Body)
	assert.Equal(t, "application/json", got.Header.Get("Content-Type"))
	assert.Equal(t, body, primary.requests()[0].Body, "the primary got the whole body, untouched")
}

func TestMirror_BodiesOverTheCapAreNotMirrored(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	m := metrics.New()
	section := unsafeSection(shadow.URL())
	section.MaxBodyBytes = 10
	router := newMirrorRouter(t, m, mirrorRouteTo(primary.URL(), section))

	big := strings.Repeat("x", 11)
	require.Equal(t, http.StatusOK, post(router, "/upload", big).Code)

	// Unknown length (chunked): judged by what the primary path read.
	req := httptest.NewRequest(http.MethodPost, "/upload", io.MultiReader(strings.NewReader(big)))
	req.ContentLength = -1
	require.Equal(t, http.StatusOK, serveMirror(router, req).Code)

	shadow.never(t, "bodies over max_body_bytes aren't mirrored")
	assert.Equal(t, 2.0, testutil.ToFloat64(m.MirrorDropped.WithLabelValues("/", mirrorDropBodyTooLarge)))
	for _, r := range primary.requests() {
		assert.Equal(t, big, r.Body, "the primary still gets the whole body")
	}

	require.Equal(t, http.StatusOK, post(router, "/upload", "small").Code)
	assert.Equal(t, "small", shadow.waitFor(t, 1)[0].Body)
}

func TestMirror_CredentialsAreStrippedByDefault(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL())))

	creds := []string{
		"Authorization", "Bearer client-token",
		"Cookie", "session=abc",
		"X-API-Key", "demo-free-key",
		"X-Auth-Token", "t0k3n",
		"X-Tenant", "acme",
	}
	mirrorGet(router, "/me", creds...)
	got := shadow.waitFor(t, 1)[0]
	for _, h := range []string{"Authorization", "Cookie", "X-Api-Key", "X-Auth-Token"} {
		assert.Empty(t, got.Header.Get(h), "%s never reaches the shadow by default", h)
	}
	assert.Equal(t, "acme", got.Header.Get("X-Tenant"))

	p := primary.requests()[0]
	assert.Equal(t, "Bearer client-token", p.Header.Get("Authorization"), "the primary still gets them")
	assert.Equal(t, "session=abc", p.Header.Get("Cookie"))
	assert.Equal(t, "demo-free-key", p.Header.Get("X-Api-Key"))
}

func TestMirror_CustomAPIKeyHeaderIsACredentialToo(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	router, err := NewRouter([]config.Route{mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL()))},
		noRetryProxyConfig(), nil, nil, WithAPIKeyHeader("X-Gateway-Client"))
	require.NoError(t, err)
	t.Cleanup(router.Close)

	mirrorGet(router, "/me", "X-Gateway-Client", "k1")
	assert.Empty(t, shadow.waitFor(t, 1)[0].Header.Get("X-Gateway-Client"))
}

func TestMirror_ForwardCredentialsAndExcludeHeaders(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	section := mirrorSection(shadow.URL())
	section.ForwardCredentials = true
	section.ExcludeHeaders = []string{"X-Tenant"}
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), section))

	mirrorGet(router, "/me", "Authorization", "Bearer t", "Cookie", "a=b", "X-Tenant", "acme")
	got := shadow.waitFor(t, 1)[0]
	assert.Equal(t, "Bearer t", got.Header.Get("Authorization"))
	assert.Equal(t, "a=b", got.Header.Get("Cookie"))
	assert.Empty(t, got.Header.Get("X-Tenant"))
}

var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)

func TestMirror_MirroredRequestsAreMarked(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL())))

	mirrorGet(router, "/a")
	mirrorGet(router, "/b")
	got := shadow.waitFor(t, 2)
	ids := map[string]bool{}
	for _, r := range got {
		assert.Equal(t, "true", r.Header.Get("X-Gatekeeper-Mirror"))
		id := r.Header.Get("X-Gatekeeper-Mirror-Id")
		assert.Regexp(t, hex32, id)
		ids[id] = true
	}
	assert.Len(t, ids, 2, "every mirrored request has an ID of its own")
	for _, r := range primary.requests() {
		assert.Empty(t, r.Header.Get("X-Gatekeeper-Mirror"), "the primary request is never marked")
		assert.Empty(t, r.Header.Get("X-Gatekeeper-Mirror-Id"))
	}
}

func TestMirror_HostOverride(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	section := mirrorSection(shadow.URL())
	section.HostOverride = "orders-v2.internal"
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), section))

	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	req.Host = "api.example.com"
	serveMirror(router, req)
	assert.Equal(t, "orders-v2.internal", shadow.waitFor(t, 1)[0].Host)
	assert.Equal(t, "api.example.com", primary.requests()[0].Host)
}

func TestMirror_SameHostAsThePrimaryWithoutOverride(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL())))
	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	req.Host = "api.example.com"
	serveMirror(router, req)
	assert.Equal(t, primary.waitFor(t, 1)[0].Host, shadow.waitFor(t, 1)[0].Host)
}

func TestMirror_MirrorsTheFinalForwardedRequest(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	rt := mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL()))
	rt.PathPrefix = "/api"
	rt.Transform.Request = config.RequestTransform{
		StripPrefix:       true,
		SetHeaders:        map[string]string{"X-Version": "2"},
		RemoveHeaders:     []string{"X-Debug"},
		AddQueryParams:    map[string]string{"source": "gateway"},
		RemoveQueryParams: []string{"secret"},
	}
	router := newMirrorRouter(t, nil, rt)

	mirrorGet(router, "/api/users/7?secret=s&page=2", "X-Debug", "1")
	p, s := primary.waitFor(t, 1)[0], shadow.waitFor(t, 1)[0]
	assert.Equal(t, "/users/7", s.Path)
	assert.Equal(t, p.Path, s.Path)
	assert.Equal(t, p.RawQuery, s.RawQuery)
	assert.NotContains(t, s.RawQuery, "secret")
	assert.Contains(t, s.RawQuery, "source=gateway")
	assert.Equal(t, "2", s.Header.Get("X-Version"))
	assert.Empty(t, s.Header.Get("X-Debug"))
	assert.Equal(t, p.Header.Get("X-Forwarded-For"), s.Header.Get("X-Forwarded-For"))
}

func TestMirror_SafeMethodsOnlyByDefault(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	m := metrics.New()
	router := newMirrorRouter(t, m, mirrorRouteTo(primary.URL(), mirrorSection(shadow.URL())))

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		rec := serveMirror(router, httptest.NewRequest(method, "/orders", strings.NewReader("{}")))
		require.Equal(t, http.StatusOK, rec.Code)
	}
	shadow.never(t, "unsafe methods aren't mirrored without allow_unsafe_methods")

	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		serveMirror(router, httptest.NewRequest(method, "/orders", nil))
	}
	got := shadow.waitFor(t, 3)
	methods := map[string]bool{}
	for _, r := range got {
		methods[r.Method] = true
	}
	assert.Equal(t, map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true}, methods)
}

func TestMirror_UnsafeMethodsWithTheOptIn(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), unsafeSection(shadow.URL())))

	post(router, "/orders", "a")
	serveMirror(router, httptest.NewRequest(http.MethodPut, "/orders/1", strings.NewReader("b")))
	serveMirror(router, httptest.NewRequest(http.MethodDelete, "/orders/1", nil))
	got := shadow.waitFor(t, 2)
	assert.ElementsMatch(t, []string{"POST", "PUT"}, []string{got[0].Method, got[1].Method})
	assert.Len(t, shadow.requests(), 2, "DELETE isn't listed")
}

func TestMirror_SamplePercent(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)

	none := newShadowBackend(t, "none", nil)
	zero := mirrorSection(none.URL())
	p0 := 0.0
	zero.SamplePercent = &p0
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), zero))
	for range 50 {
		mirrorGet(router, "/x")
	}
	none.never(t, "sample_percent 0 mirrors nothing")

	some := newShadowBackend(t, "some", nil)
	ten := mirrorSection(some.URL())
	p10 := 10.0
	ten.SamplePercent = &p10
	ten.QueueSize = 1000
	router = newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), ten))
	const n = 2000
	for range n {
		mirrorGet(router, "/x")
	}
	require.Eventually(t, func() bool { return router.routes[0].mirror.state.Pool().Depth() == 0 }, 5*time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool { return router.routes[0].mirror.state.Pool().Running() == 0 }, 5*time.Second, 5*time.Millisecond)
	got := float64(some.hits.Load()) / n * 100
	assert.InDelta(t, 10, got, 3.5, "about 10%% mirrored, got %.1f%%", got)
}

func TestMirror_RoutesWithoutMirrorAreUnchanged(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	m := metrics.New()
	router := newMirrorRouter(t, m, config.Route{PathPrefix: "/", Target: primary.URL()})

	rt := &router.routes[0]
	assert.Nil(t, rt.mirror)
	assert.False(t, rt.proxy.Transport.(*retryTransport).mirrored, "the transport never looks for a mirror call")
	assert.Empty(t, router.mirrors.Routes(), "no pool, no worker goroutines")

	rec := mirrorGet(router, "/orders", "Authorization", "Bearer t")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "primary", rec.Body.String())
	assert.Equal(t, "Bearer t", primary.requests()[0].Header.Get("Authorization"))
	assert.Zero(t, testutil.CollectAndCount(m.MirrorRequests))
	assert.Zero(t, testutil.CollectAndCount(m.MirrorDropped))
}

func TestMirror_DisabledSectionMirrorsNothing(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	section := mirrorSection(shadow.URL())
	section.Enabled = false
	router := newMirrorRouter(t, nil, mirrorRouteTo(primary.URL(), section))
	assert.Nil(t, router.routes[0].mirror)
	mirrorGet(router, "/x")
	shadow.never(t, "enabled: false")
}

func TestMirror_RequestLogSaysWhetherTheRequestWasMirrored(t *testing.T) {
	checkLeaks(t)
	primary := newShadowBackend(t, "primary", nil)
	shadow := newShadowBackend(t, "shadow", nil)
	zero := 0.0
	sampled := mirrorSection(shadow.URL())
	sampled.SamplePercent = &zero
	rtNone := config.Route{PathPrefix: "/none", Target: primary.URL(), Mirror: sampled}
	rtAll := config.Route{PathPrefix: "/all", Target: primary.URL(), Mirror: mirrorSection(shadow.URL())}
	rtOff := config.Route{PathPrefix: "/off", Target: primary.URL()}
	router := newMirrorRouter(t, nil, rtNone, rtAll, rtOff)

	var buf syncBuffer
	logged := middleware.RequestLogger(log.New(&buf, "", 0))(router)
	line := func(path string) string {
		before := len(buf.String())
		serveMirror(logged, httptest.NewRequest(http.MethodGet, path, nil))
		return strings.TrimSpace(buf.String()[before:])
	}
	assert.True(t, strings.HasSuffix(line("/all"), " mirrored=true"))
	assert.True(t, strings.HasSuffix(line("/none"), " mirrored=false"), "not sampled")
	assert.NotContains(t, line("/off"), "mirrored=", "a route without mirroring logs as before")
	shadow.waitFor(t, 1)
}
