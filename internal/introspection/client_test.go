package introspection

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
)

const secretToken = "tok_7Hq2-very-secret-opaque-token"

func newTestClient(t *testing.T, cfg config.IntrospectionConfig) *Client {
	t.Helper()
	secret, err := cfg.ClientSecret()
	require.NoError(t, err)
	c, err := NewClient(cfg, secret)
	require.NoError(t, err)
	t.Cleanup(c.Close)
	return c
}

func TestClient_SendsAnRFC7662RequestWithBasicAuth(t *testing.T) {
	f := newFakeIdP(t)
	f.issue(secretToken, "alice", "a b", time.Hour, nil)
	c := newTestClient(t, cfgFor(t, f))

	body, err := c.Call(context.Background(), secretToken)
	require.NoError(t, err)
	r, err := Parse(body)
	require.NoError(t, err)
	assert.True(t, r.Active)

	f.mu.Lock()
	defer f.mu.Unlock()
	assert.True(t, f.lastReq.basicOK, "HTTP Basic client authentication")
	// RFC 6749 2.3.1: form-encoded, then Basic-encoded.
	assert.Equal(t, "gate+keeper%3A1", f.lastReq.user)
	assert.Equal(t, "s3cr%25t%3Apass+word", f.lastReq.pass)
	assert.Equal(t, "application/x-www-form-urlencoded", f.lastReq.contentType)
	assert.Equal(t, "application/json", f.lastReq.accept)
	assert.Equal(t, secretToken, f.lastReq.form.Get("token"), "the token goes in the form body")
	assert.Equal(t, "access_token", f.lastReq.form.Get("token_type_hint"))
}

func TestClient_FailuresWrapErrUnavailableWithoutSecrets(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  func(*fakeIdP)
		cfg    func(*config.IntrospectionConfig)
		reason string
	}{
		{"500", func(f *fakeIdP) { f.setStatus(500) }, nil, "endpoint answered 500"},
		{"401", func(f *fakeIdP) { f.setStatus(401) }, nil, "endpoint answered 401"},
		{"timeout", func(f *fakeIdP) { f.delay = 300 * time.Millisecond },
			func(c *config.IntrospectionConfig) { c.Timeout.Duration = 50 * time.Millisecond }, "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeIdP(t)
			tc.setup(f)
			var edits []func(*config.IntrospectionConfig)
			if tc.cfg != nil {
				edits = append(edits, tc.cfg)
			}
			c := newTestClient(t, cfgFor(t, f, edits...))
			start := time.Now()
			_, err := c.Call(context.Background(), secretToken)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrUnavailable)
			assert.Contains(t, err.Error(), tc.reason)
			assert.NotContains(t, err.Error(), secretToken)
			assert.NotContains(t, err.Error(), "s3cr")
			assert.Less(t, time.Since(start), 2*time.Second)
		})
	}

	t.Setenv(secretEnv, testSecret)
	unreachable := newTestClient(t, config.IntrospectionConfig{
		Endpoint: "http://127.0.0.1:1/introspect", ClientID: "c", ClientSecretEnv: secretEnv,
	}.WithDefaults())
	_, err := unreachable.Call(context.Background(), secretToken)
	assert.ErrorIs(t, err, ErrUnavailable)
	assert.Contains(t, err.Error(), "connection error")
	assert.NotContains(t, err.Error(), "127.0.0.1", "the URL isn't quoted")
}

func TestClient_CapsTheResponseSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"active":true,"pad":"` + strings.Repeat("x", 4096) + `"}`))
	}))
	defer srv.Close()
	t.Setenv(secretEnv, testSecret)
	cfg := config.IntrospectionConfig{Endpoint: srv.URL, ClientID: "c", ClientSecretEnv: secretEnv, MaxResponseBytes: 1024}.WithDefaults()
	c := newTestClient(t, cfg)
	_, err := c.Call(context.Background(), secretToken)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrUnavailable)
	assert.Contains(t, err.Error(), "response larger than 1024 bytes")

	cfg.MaxResponseBytes = 8192
	_, err = newTestClient(t, cfg).Call(context.Background(), secretToken)
	assert.NoError(t, err, "under the cap is fine")
}

func TestClient_RefusesRedirectsToOtherHosts(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		_, _ = w.Write([]byte(`{"active":true,"sub":"mallory"}`))
	}))
	defer other.Close()
	same := http.NewServeMux()
	same.HandleFunc("/old", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/introspect", http.StatusPermanentRedirect)
	})
	same.HandleFunc("/away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/introspect", http.StatusTemporaryRedirect)
	})
	same.HandleFunc("/introspect", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"active":true,"sub":"alice"}`))
	})
	srv := httptest.NewServer(same)
	defer srv.Close()

	t.Setenv(secretEnv, testSecret)
	at := func(path string) *Client {
		return newTestClient(t, config.IntrospectionConfig{Endpoint: srv.URL + path, ClientID: "c", ClientSecretEnv: secretEnv}.WithDefaults())
	}

	body, err := at("/old").Call(context.Background(), secretToken)
	require.NoError(t, err, "a redirect on the endpoint's own host is followed")
	assert.Contains(t, string(body), "alice")

	_, err = at("/away").Call(context.Background(), secretToken)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrUnavailable)
	assert.Contains(t, err.Error(), "redirect to another host refused")
	assert.Zero(t, elsewhere.Load(), "the token never reached the other host")
}

func TestErrorClass(t *testing.T) {
	assert.Equal(t, "timeout", errorClass(context.DeadlineExceeded))
	assert.Equal(t, "canceled", errorClass(context.Canceled))
	assert.Equal(t, "connection error", errorClass(errors.New("dial tcp: refused")))
}
