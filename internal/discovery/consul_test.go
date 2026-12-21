package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	"gatekeeper/internal/config"
)

// fakeConsul serves /v1/health/service/<name> with blocking queries: a
// query with ?index=N waits until the index moves past N or ?wait runs
// out.
type fakeConsul struct {
	t *testing.T

	mu       sync.Mutex
	index    uint64
	entries  []map[string]any
	status   int
	changed  chan struct{}
	queries  []url.Values
	tokens   []string
	inFlight int
}

func newFakeConsul(t *testing.T) (*fakeConsul, *httptest.Server) {
	fc := &fakeConsul{t: t, index: 10, status: http.StatusOK, changed: make(chan struct{})}
	srv := httptest.NewServer(fc)
	t.Cleanup(srv.Close)
	return fc, srv
}

func consulService(id, addr string, port int, tags []string, statuses ...string) map[string]any {
	var checks []map[string]any
	for i, s := range statuses {
		checks = append(checks, map[string]any{"CheckID": "c" + strconv.Itoa(i), "Status": s})
	}
	return map[string]any{
		"Node":    map[string]any{"Address": "10.9.9.9", "Datacenter": "dc1"},
		"Service": map[string]any{"ID": id, "Address": addr, "Port": port, "Tags": tags, "Weights": map[string]any{"Passing": 2}},
		"Checks":  checks,
	}
}

// set replaces the catalog and moves the index on.
func (fc *fakeConsul) set(entries ...map[string]any) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	fc.entries = entries
	fc.index++
	close(fc.changed)
	fc.changed = make(chan struct{})
}

func (fc *fakeConsul) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fc.mu.Lock()
	fc.queries = append(fc.queries, q)
	fc.tokens = append(fc.tokens, r.Header.Get("X-Consul-Token"))
	if fc.status != http.StatusOK {
		status := fc.status
		fc.mu.Unlock()
		http.Error(w, "ACL not found", status)
		return
	}
	if want, _ := strconv.ParseUint(q.Get("index"), 10, 64); want > 0 && want >= fc.index {
		wait, _ := time.ParseDuration(q.Get("wait"))
		changed := fc.changed
		fc.inFlight++
		fc.mu.Unlock()
		select {
		case <-changed:
		case <-time.After(wait):
		case <-r.Context().Done():
		}
		fc.mu.Lock()
		fc.inFlight--
	}
	entries, index := fc.entries, fc.index
	fc.mu.Unlock()
	w.Header().Set("X-Consul-Index", strconv.FormatUint(index, 10))
	_ = json.NewEncoder(w).Encode(entries)
}

func (fc *fakeConsul) snapshot() ([]url.Values, []string) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return append([]url.Values(nil), fc.queries...), append([]string(nil), fc.tokens...)
}

func consulConfig(addr string, mod func(*config.ConsulDiscovery)) config.DiscoveryConfig {
	cfg := config.DiscoveryConfig{
		Type: config.DiscoveryConsul, MaxInstances: 100, AllowedCIDRs: []string{"10.0.0.0/8"},
		RefreshInterval: config.Duration{Duration: 50 * time.Millisecond},
		Consul: &config.ConsulDiscovery{
			Address: addr, Service: "api", WaitTime: config.Duration{Duration: 2 * time.Second},
		},
	}
	if mod != nil {
		mod(cfg.Consul)
	}
	return cfg
}

func runConsulGroup(t *testing.T, cfg config.DiscoveryConfig, logger *log.Logger, obs Observer) *Group {
	t.Helper()
	src, err := NewSource(&cfg, Env{Group: "/api", Logger: logger, Observer: obs})
	require.NoError(t, err)
	g, err := newGroup("/api", cfg, src, obs, logger)
	require.NoError(t, err)
	g.start()
	t.Cleanup(g.stop)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	g.waitFirst(ctx)
	return g
}

func TestConsul_OnlyPassingTaggedInstances(t *testing.T) {
	fc, srv := newFakeConsul(t)
	fc.set(
		consulService("a", "10.0.0.1", 8080, []string{"v2", "blue"}, "passing", "passing"),
		consulService("b", "10.0.0.2", 8080, []string{"v2"}, "passing", "critical"), // a failing check
		consulService("c", "10.0.0.3", 8080, []string{"v1"}, "passing"),             // wrong tag
		consulService("d", "", 9090, []string{"v2"}, "passing"),                     // node address
		consulService("e", "10.0.0.5", 8080, []string{"v2"}, "warning"),
	)
	cfg := consulConfig(srv.URL, func(c *config.ConsulDiscovery) {
		c.Datacenter, c.Tags = "dc1", []string{"v2"}
	})
	g := runConsulGroup(t, cfg, quiet, nil)

	st := g.State()
	assert.Equal(t, []string{"10.0.0.1:8080", "10.9.9.9:9090"}, addrs(st))
	assert.Equal(t, 2, st.Instances[0].Weight, "Weights.Passing")
	assert.Equal(t, "a", st.Instances[0].Metadata["consul_service_id"])

	queries, _ := fc.snapshot()
	q := queries[0]
	assert.Equal(t, "1", q.Get("passing"), "Consul is asked for passing instances only")
	assert.Equal(t, "dc1", q.Get("dc"))
	assert.Equal(t, []string{"v2"}, q["tag"])
	assert.Empty(t, q.Get("index"), "the first query answers at once")
}

func TestConsul_BlockingQueriesDeliverChangesPromptly(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	fc, srv := newFakeConsul(t)
	fc.set(consulService("a", "10.0.0.1", 80, nil, "passing"))
	g := runConsulGroup(t, consulConfig(srv.URL, nil), quiet, nil)
	assert.Equal(t, []string{"10.0.0.1:80"}, addrs(g.State()))

	eventually(t, func() bool {
		fc.mu.Lock()
		defer fc.mu.Unlock()
		return fc.inFlight == 1
	}, "a blocking query waits on the index")
	queries, _ := fc.snapshot()
	last := queries[len(queries)-1]
	assert.Equal(t, "11", last.Get("index"))
	assert.Equal(t, "2s", last.Get("wait"))

	start := time.Now()
	fc.set(consulService("a", "10.0.0.1", 80, nil, "passing"), consulService("b", "10.0.0.2", 80, nil, "passing"))
	eventually(t, func() bool { return len(addrs(g.State())) == 2 }, "the change arrives")
	assert.Less(t, time.Since(start), time.Second, "without waiting out wait_time")

	// A blocking query that times out with the same index changes nothing.
	refreshes := g.Status().Refreshes
	time.Sleep(2500 * time.Millisecond)
	assert.Equal(t, refreshes, g.Status().Refreshes, "an unchanged index isn't a new result")
	g.stop()
	srv.Close()
}

type reconnectObserver struct {
	nopObserver
	mu         sync.Mutex
	reconnects int
}

func (o *reconnectObserver) Reconnected(_, source string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if source == config.DiscoveryConsul {
		o.reconnects++
	}
}

func TestConsul_ErrorsKeepTheLastKnownGoodSet(t *testing.T) {
	fc, srv := newFakeConsul(t)
	fc.set(consulService("a", "10.0.0.1", 80, nil, "passing"))
	obs := &reconnectObserver{}
	g := runConsulGroup(t, consulConfig(srv.URL, nil), quiet, obs)

	fc.mu.Lock()
	fc.status = http.StatusInternalServerError
	fc.mu.Unlock()
	fc.set(consulService("a", "10.0.0.1", 80, nil, "passing")) // wake the blocking query
	eventually(t, func() bool { return g.Status().Failures > 0 }, "the error is seen")
	assert.Equal(t, []string{"10.0.0.1:80"}, addrs(g.State()))
	assert.Contains(t, g.Status().LastError, "500")
	obs.mu.Lock()
	assert.Positive(t, obs.reconnects)
	obs.mu.Unlock()

	fc.mu.Lock()
	fc.status = http.StatusOK
	fc.mu.Unlock()
	fc.set(consulService("b", "10.0.0.2", 80, nil, "passing"))
	eventually(t, func() bool { return len(addrs(g.State())) == 1 && addrs(g.State())[0] == "10.0.0.2:80" }, "recovers")
}

func TestConsul_IndexGoingBackwardsStartsOver(t *testing.T) {
	fc, srv := newFakeConsul(t)
	fc.set(consulService("a", "10.0.0.1", 80, nil, "passing"))
	g := runConsulGroup(t, consulConfig(srv.URL, nil), quiet, nil)

	fc.mu.Lock()
	fc.index = 2 // a restored snapshot
	fc.entries = []map[string]any{consulService("b", "10.0.0.2", 80, nil, "passing")}
	close(fc.changed)
	fc.changed = make(chan struct{})
	fc.mu.Unlock()
	eventually(t, func() bool { return len(addrs(g.State())) == 1 && addrs(g.State())[0] == "10.0.0.2:80" }, "the reset index's answer applies")
	eventually(t, func() bool {
		queries, _ := fc.snapshot()
		last := queries[len(queries)-1]
		return last.Get("index") == "2"
	}, "blocking resumes from the new index")
}

func TestConsul_ForcedRefreshAbandonsTheBlockingQuery(t *testing.T) {
	fc, srv := newFakeConsul(t)
	fc.set(consulService("a", "10.0.0.1", 80, nil, "passing"))
	g := runConsulGroup(t, consulConfig(srv.URL, func(c *config.ConsulDiscovery) { c.WaitTime.Duration = time.Minute }), quiet, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := g.Refresh(ctx)
	require.NoError(t, err)
	assert.EqualValues(t, 2, st.Refreshes)
}

func TestConsul_TokenFromEnvOrFileIsSentButNeverLogged(t *testing.T) {
	const secret = "b1946ac9-2f6e-4c3b-a4d0-very-secret"
	fc, srv := newFakeConsul(t)
	fc.set(consulService("a", "10.0.0.1", 80, nil, "passing"))

	t.Setenv("GK_TEST_CONSUL_TOKEN", secret)
	var logs bytes.Buffer
	logger := log.New(&logs, "", 0)
	g := runConsulGroup(t, consulConfig(srv.URL, func(c *config.ConsulDiscovery) { c.TokenEnv = "GK_TEST_CONSUL_TOKEN" }), logger, nil)
	_, tokens := fc.snapshot()
	assert.Equal(t, secret, tokens[0], "sent as X-Consul-Token")

	// Consul refuses the token: the error and the log say so without it.
	fc.mu.Lock()
	fc.status = http.StatusForbidden
	fc.mu.Unlock()
	fc.set()
	eventually(t, func() bool { return g.Status().Failures > 0 }, "the refusal is seen")
	g.stop()
	assert.Contains(t, g.Status().LastError, "403")
	assert.NotContains(t, g.Status().LastError, secret)
	assert.NotContains(t, logs.String(), secret)
	assert.Contains(t, logs.String(), "403", "the failure itself is logged")

	// From a file, re-read for every query so rotation is picked up.
	fc.mu.Lock()
	fc.status = http.StatusOK
	fc.mu.Unlock()
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte("first-token\n"), 0o600))
	g2 := runConsulGroup(t, consulConfig(srv.URL, func(c *config.ConsulDiscovery) { c.TokenFile = path }), quiet, nil)
	require.NoError(t, os.WriteFile(path, []byte("rotated-token\n"), 0o600))
	fc.set(consulService("a", "10.0.0.1", 80, nil, "passing"))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := g2.Refresh(ctx)
	require.NoError(t, err)
	_, tokens = fc.snapshot()
	assert.Contains(t, tokens, "first-token")
	assert.Equal(t, "rotated-token", tokens[len(tokens)-1])
}

func TestConsul_MissingTokenSourcesFailWithoutLeaking(t *testing.T) {
	_, err := newConsulSource(&config.DiscoveryConfig{Consul: &config.ConsulDiscovery{
		Address: "http://127.0.0.1:1", Service: "api", TokenEnv: "GK_TEST_UNSET_TOKEN_VAR",
	}}, Env{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "GK_TEST_UNSET_TOKEN_VAR")

	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte("  \n"), 0o600))
	_, err = newConsulSource(&config.DiscoveryConfig{Consul: &config.ConsulDiscovery{
		Address: "http://127.0.0.1:1", Service: "api", TokenFile: path,
	}}, Env{})
	assert.ErrorContains(t, err, "is empty")
}

func TestConsul_TLS(t *testing.T) {
	fc := &fakeConsul{t: t, index: 10, status: http.StatusOK, changed: make(chan struct{})}
	srv := httptest.NewTLSServer(fc)
	defer srv.Close()
	fc.set(consulService("a", "10.0.0.1", 80, nil, "passing"))

	// Untrusted: refused.
	g := runConsulGroup(t, consulConfig(srv.URL, func(c *config.ConsulDiscovery) { c.TLS.Enabled = true }), quiet, nil)
	assert.Contains(t, g.Status().LastError, "certificate")
	assert.Empty(t, g.State().Instances)

	// insecure_skip_verify works, with a warning.
	var logs bytes.Buffer
	g = runConsulGroup(t, consulConfig(srv.URL, func(c *config.ConsulDiscovery) {
		c.TLS.Enabled, c.TLS.InsecureSkipVerify = true, true
	}), log.New(&logs, "", 0), nil)
	assert.Equal(t, []string{"10.0.0.1:80"}, addrs(g.State()))
	assert.Contains(t, logs.String(), "insecure_skip_verify")
}
