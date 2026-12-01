package introspection

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gatekeeper/internal/config"
)

const (
	testClientID = "gate keeper:1" // a space and a colon, to check form-encoding
	testSecret   = "s3cr%t:pass word"
	secretEnv    = "TEST_INTROSPECTION_CLIENT_SECRET"
)

// fakeIdP is an introspection endpoint answering from a table of tokens.
// Unknown tokens are inactive.
type fakeIdP struct {
	srv   *httptest.Server
	calls atomic.Int32

	mu      sync.Mutex
	tokens  map[string]map[string]any
	status  int           // non-zero: answer with this status instead
	delay   time.Duration // wait this long first
	block   chan struct{} // non-nil: wait until closed
	lastReq struct {
		user, pass, contentType, accept string
		basicOK                         bool
		form                            url.Values
	}
}

func newFakeIdP(t testing.TB) *fakeIdP {
	t.Helper()
	f := &fakeIdP{tokens: map[string]map[string]any{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) serve(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	_ = r.ParseForm()
	user, pass, ok := r.BasicAuth()
	f.mu.Lock()
	f.lastReq.user, f.lastReq.pass, f.lastReq.basicOK = user, pass, ok
	f.lastReq.contentType, f.lastReq.accept = r.Header.Get("Content-Type"), r.Header.Get("Accept")
	f.lastReq.form = r.PostForm
	status, delay, block := f.status, f.delay, f.block
	resp, known := f.tokens[r.PostForm.Get("token")]
	f.mu.Unlock()

	if block != nil {
		<-block
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	if !known {
		resp = map[string]any{"active": false}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// issue makes token active for sub with scope, expiring in ttl, plus
// extra response fields.
func (f *fakeIdP) issue(token, sub, scope string, ttl time.Duration, extra map[string]any) {
	resp := map[string]any{"active": true, "sub": sub, "scope": scope, "exp": time.Now().Add(ttl).Unix()}
	for k, v := range extra {
		resp[k] = v
	}
	f.mu.Lock()
	f.tokens[token] = resp
	f.mu.Unlock()
}

func (f *fakeIdP) revoke(token string) {
	f.mu.Lock()
	delete(f.tokens, token)
	f.mu.Unlock()
}

func (f *fakeIdP) setStatus(status int) {
	f.mu.Lock()
	f.status = status
	f.mu.Unlock()
}

// cfgFor is an introspection config for f's endpoint, with plain http
// allowed (httptest) and the secret in an environment variable.
func cfgFor(t *testing.T, f *fakeIdP, edit ...func(*config.IntrospectionConfig)) config.IntrospectionConfig {
	t.Helper()
	t.Setenv(secretEnv, testSecret)
	cfg := config.IntrospectionConfig{
		Endpoint:          f.srv.URL + "/introspect",
		AllowInsecureHTTP: true,
		ClientID:          testClientID,
		ClientSecretEnv:   secretEnv,
	}
	for _, e := range edit {
		e(&cfg)
	}
	return cfg.WithDefaults()
}
