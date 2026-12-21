package discovery

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	"gatekeeper/internal/config"
)

const validYAML = `backends:
  - address: 10.0.0.1:8080
    weight: 3
    tags: [blue]
    metadata: {zone: eu-1a}
  - address: 10.0.0.2:8080
`

func TestParseBackendsFile_YAMLAndJSON(t *testing.T) {
	insts, err := parseBackendsFile("b.yaml", []byte(validYAML))
	require.NoError(t, err)
	assert.Equal(t, []Instance{
		{Address: "10.0.0.1:8080", Weight: 3, Tags: []string{"blue"}, Metadata: map[string]string{"zone": "eu-1a"}},
		{Address: "10.0.0.2:8080"},
	}, insts)

	insts, err = parseBackendsFile("b.json", []byte(`{"backends": [{"address": "10.0.0.3:80", "weight": 2, "tags": ["x"]}]}`))
	require.NoError(t, err)
	assert.Equal(t, []Instance{{Address: "10.0.0.3:80", Weight: 2, Tags: []string{"x"}}}, insts)
}

func TestParseBackendsFile_RefusesTheWholeFileOnAnyError(t *testing.T) {
	cases := map[string]struct{ path, data, want string }{
		"empty":         {"b.yaml", "  \n", "is empty"},
		"partial yaml":  {"b.yaml", "backends:\n  - address: 10.0.0.1:80\n  - addr", "b.yaml"},
		"partial json":  {"b.json", `{"backends": [{"address": "10.0.0.1:80"}`, "unexpected EOF"},
		"unknown field": {"b.yaml", "backends:\n  - address: 10.0.0.1:80\n    wieght: 2\n", "wieght"},
		"json unknown":  {"b.json", `{"backend": []}`, "unknown field"},
		"no port":       {"b.yaml", "backends:\n  - address: 10.0.0.1\n", "must be ip:port"},
		"bad port":      {"b.yaml", "backends:\n  - address: 10.0.0.1:70000\n", "port must be 1-65535"},
		"weight":        {"b.yaml", "backends:\n  - address: 10.0.0.1:80\n    weight: 20000\n", "weight must be between"},
		"empty tag":     {"b.yaml", "backends:\n  - address: 10.0.0.1:80\n    tags: ['']\n", "tags must not be empty"},
		"duplicate":     {"b.yaml", "backends:\n  - address: 10.0.0.1:80\n  - address: 10.0.0.1:80\n", "listed twice"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := parseBackendsFile(tc.path, []byte(tc.data))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

// runFileGroup runs a group over a file source for path, polling or
// watching, and returns it once the first read is in.
func runFileGroup(t *testing.T, path string, poll bool) *Group {
	t.Helper()
	src := &fileSource{path: path, debounce: 50 * time.Millisecond, poll: 20 * time.Millisecond, forcePoll: poll}
	cfg := config.DiscoveryConfig{Type: config.DiscoveryFile, MaxInstances: 100}
	g, err := newGroup("/files", cfg, src, nil, quiet)
	require.NoError(t, err)
	g.start()
	t.Cleanup(g.stop)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	g.waitFirst(ctx)
	return g
}

func eventually(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	assert.Eventually(t, cond, 3*time.Second, 10*time.Millisecond, msg)
}

func TestFileSource_FollowsChanges(t *testing.T) {
	for _, mode := range []struct {
		name string
		poll bool
	}{{"fsnotify", false}, {"polling", true}} {
		t.Run(mode.name, func(t *testing.T) {
			defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
			path := filepath.Join(t.TempDir(), "backends.yaml")
			require.NoError(t, os.WriteFile(path, []byte(validYAML), 0o600))
			g := runFileGroup(t, path, mode.poll)
			assert.Equal(t, []string{"10.0.0.1:8080", "10.0.0.2:8080"}, addrs(g.State()))

			// A change written in place.
			require.NoError(t, os.WriteFile(path, []byte("backends:\n  - address: 10.0.0.3:8080\n"), 0o600))
			eventually(t, func() bool { return len(addrs(g.State())) == 1 && addrs(g.State())[0] == "10.0.0.3:8080" }, "in-place write")

			// An atomic replace: write a temporary file, rename it over.
			tmp := path + ".tmp"
			require.NoError(t, os.WriteFile(tmp, []byte("backends:\n  - address: 10.0.0.4:8080\n  - address: 10.0.0.5:8080\n"), 0o600))
			require.NoError(t, os.Rename(tmp, path))
			eventually(t, func() bool { return len(addrs(g.State())) == 2 && addrs(g.State())[0] == "10.0.0.4:8080" }, "rename over")

			g.stop()
		})
	}
}

func TestFileSource_KeepsThePreviousSetOnAnInvalidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backends.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"backends": [{"address": "10.0.0.1:80"}]}`), 0o600))
	g := runFileGroup(t, path, true)
	require.Equal(t, []string{"10.0.0.1:80"}, addrs(g.State()))

	require.NoError(t, os.WriteFile(path, []byte(`{"backends": [{"address": "not-a-valid"}]}`), 0o600))
	eventually(t, func() bool { return g.Status().Failures > 0 }, "the invalid file is read")
	assert.Equal(t, []string{"10.0.0.1:80"}, addrs(g.State()), "the previous set stays")
	assert.Contains(t, g.Status().LastError, "must be ip:port")

	require.NoError(t, os.WriteFile(path, []byte(`{"backends": []}`), 0o600))
	eventually(t, func() bool { return g.Status().EmptyRejected > 0 }, "an emptied file is refused too")
	assert.Equal(t, []string{"10.0.0.1:80"}, addrs(g.State()))

	require.NoError(t, os.Remove(path))
	eventually(t, func() bool { return g.Status().Failures > 1 }, "a deleted file is an error")
	assert.Equal(t, []string{"10.0.0.1:80"}, addrs(g.State()))

	require.NoError(t, os.WriteFile(path, []byte(`{"backends": [{"address": "10.0.0.2:80"}]}`), 0o600))
	eventually(t, func() bool { return len(addrs(g.State())) == 1 && addrs(g.State())[0] == "10.0.0.2:80" }, "a fixed file applies")
	assert.Empty(t, g.Status().LastError)
}

func TestFileSource_DebouncesPartialWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backends.yaml")
	require.NoError(t, os.WriteFile(path, []byte(validYAML), 0o600))
	src := &fileSource{path: path, debounce: 300 * time.Millisecond, poll: time.Hour}
	g, err := newGroup("/files", config.DiscoveryConfig{Type: config.DiscoveryFile, MaxInstances: 100}, src, nil, quiet)
	require.NoError(t, err)
	g.start()
	defer g.stop()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	g.waitFirst(ctx)
	refreshes := g.Status().Refreshes

	// A writer that truncates, then writes the file in pieces, with
	// pauses shorter than the debounce.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0o600)
	require.NoError(t, err)
	for _, part := range []string{"backends:\n", "  - address: 10.0.0.7", ":8080\n"} {
		time.Sleep(50 * time.Millisecond)
		_, err := f.WriteString(part)
		require.NoError(t, err)
	}
	require.NoError(t, f.Close())

	eventually(t, func() bool { return len(addrs(g.State())) == 1 && addrs(g.State())[0] == "10.0.0.7:8080" }, "the finished file applies")
	st := g.Status()
	assert.Zero(t, st.Failures, "no half-written state was ever read")
	assert.Equal(t, refreshes+1, st.Refreshes, "the burst of writes was read once")
}

func TestFileSource_RefreshRereads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backends.yaml")
	require.NoError(t, os.WriteFile(path, []byte(validYAML), 0o600))
	src := &fileSource{path: path, debounce: time.Hour, poll: time.Hour, forcePoll: true}
	g, err := newGroup("/files", config.DiscoveryConfig{Type: config.DiscoveryFile, MaxInstances: 100}, src, nil, quiet)
	require.NoError(t, err)
	g.start()
	defer g.stop()
	require.NoError(t, os.WriteFile(path, []byte("backends:\n  - address: 10.0.0.9:1\n"), 0o600))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	g.waitFirst(ctx)
	st, err := g.Refresh(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.0.9:1"}, addrs(st.State))
}
