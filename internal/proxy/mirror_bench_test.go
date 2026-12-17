package proxy

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"gatekeeper/internal/config"
	"gatekeeper/internal/mirror"
)

// BenchmarkRouter_Mirror measures what mirroring adds to the primary
// path: the same route through the whole router to a backend, without a
// mirror section, with mirroring sampled at 0% (the decision only), and
// mirrored at 100% to a shadow backend, with and without comparing
// responses. The shadow's own work runs in the background workers; a
// full queue drops copies instead of slowing the primary.
//
// Run with: go test ./internal/proxy -run '^$' -bench Router_Mirror -benchmem
func BenchmarkRouter_Mirror(b *testing.B) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `{"id":1,"name":"widget"}`)
	})
	backend := httptest.NewServer(handler)
	defer backend.Close()
	shadow := httptest.NewServer(handler)
	defer shadow.Close()

	section := func(sample float64, compare bool) *config.RouteMirror {
		m := mirrorSection(shadow.URL)
		m.SamplePercent = &sample
		m.Methods = []string{"GET", "POST"}
		m.AllowUnsafeMethods = true
		m.QueueSize = 1024
		if compare {
			m = compareSection(shadow.URL, config.MirrorCompare{Body: config.MirrorCompareBodyJSON})
			m.Methods, m.AllowUnsafeMethods, m.QueueSize = []string{"GET", "POST"}, true, 1024
		}
		return m
	}
	for _, tc := range []struct {
		name   string
		mirror *config.RouteMirror
	}{
		{"off", nil},
		{"sampled-0pct", section(0, false)},
		{"on", section(100, false)},
		{"on-compare", section(100, true)},
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			b.Run(tc.name+"/"+method, func(b *testing.B) {
				hub := mirror.NewHub(log.New(io.Discard, "", 0))
				defer hub.Close()
				router, err := NewRouter([]config.Route{{PathPrefix: "/", Target: backend.URL, Mirror: tc.mirror}},
					noRetryProxyConfig(), nil, nil, WithMirrorHub(hub))
				if err != nil {
					b.Fatal(err)
				}
				defer router.Close()
				body := `{"item":"widget","qty":3}`
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					var r io.Reader
					if method == http.MethodPost {
						r = strings.NewReader(body)
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, httptest.NewRequest(method, "/orders?limit=5", r))
					if rec.Code != http.StatusOK {
						b.Fatalf("status %d", rec.Code)
					}
				}
			})
		}
	}
}
