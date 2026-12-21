package discovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	"gatekeeper/internal/config"
)

// The "managed" test type: every source it builds answers at once with
// the instances its config's allowed_cidrs name (one per range, at .1:80)
// and counts itself as running while Run runs.
var (
	managedRunning atomic.Int64
	managedBuilt   atomic.Int64
	registerOnce   sync.Once
	silentTypes    atomic.Int64
)

// quiet is a logger for managers whose logs no test reads.
var quiet = log.New(io.Discard, "", 0)

type managedSource struct{ cfg config.DiscoveryConfig }

func (s managedSource) Run(ctx context.Context, refresh <-chan struct{}, emit func(Update)) {
	managedRunning.Add(1)
	defer managedRunning.Add(-1)
	for {
		var out []Instance
		for _, c := range s.cfg.AllowedCIDRs {
			out = append(out, Instance{Address: c[:len(c)-len("0/24")] + "1:80"})
		}
		emit(Update{Instances: out})
		select {
		case <-ctx.Done():
			return
		case <-refresh:
		}
	}
}

func registerManaged() {
	registerOnce.Do(func() {
		Register("managed", func(cfg *config.DiscoveryConfig, _ Env) (Source, error) {
			managedBuilt.Add(1)
			return managedSource{cfg: *cfg}, nil
		})
	})
}

func managedSpec(name, cidr string) GroupSpec {
	return GroupSpec{Name: name, Config: config.DiscoveryConfig{Type: "managed", MaxInstances: 10, AllowedCIDRs: []string{cidr}}}
}

func TestManager_WaitsForFirstResultsAndActivates(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	registerManaged()
	m := NewManager(quiet)
	gen, err := m.Prepare([]GroupSpec{managedSpec("/a", "10.1.1.0/24")})
	require.NoError(t, err)
	g, ok := gen.Group("/a")
	require.True(t, ok)
	assert.Equal(t, []string{"10.1.1.1:80"}, addrs(g.State()), "Prepare waited for the first result")
	_, live := m.Group("/a")
	assert.False(t, live, "not live before Activate")
	gen.Activate()
	_, live = m.Group("/a")
	assert.True(t, live)
	m.Close()
}

func TestManager_ReloadRecreatesOnlyChangedGroups(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	registerManaged()
	obs := newRecordingObserver()
	m := NewManager(quiet, WithObserver(obs))
	defer m.Close()

	gen1, err := m.Prepare([]GroupSpec{managedSpec("/a", "10.1.1.0/24"), managedSpec("/b", "10.2.2.0/24"), managedSpec("/c", "10.3.3.0/24")})
	require.NoError(t, err)
	gen1.Activate()
	a1, _ := m.Group("/a")
	b1, _ := m.Group("/b")
	built := managedBuilt.Load()

	// /a unchanged, /b changed, /c dropped, /d new.
	gen2, err := m.Prepare([]GroupSpec{managedSpec("/a", "10.1.1.0/24"), managedSpec("/b", "10.9.9.0/24"), managedSpec("/d", "10.4.4.0/24")})
	require.NoError(t, err)
	assert.Equal(t, built+2, managedBuilt.Load(), "only /b and /d got new watchers")
	a2, _ := gen2.Group("/a")
	assert.Same(t, a1, a2, "an unchanged group is kept, with its instances")
	_, stillLive := m.Group("/c")
	assert.True(t, stillLive, "nothing changes for the live config before Activate")

	gen2.Activate()
	b2, _ := m.Group("/b")
	assert.NotSame(t, b1, b2)
	assert.Equal(t, []string{"10.9.9.1:80"}, addrs(b2.State()))
	_, live := m.Group("/c")
	assert.False(t, live)
	names := []string{}
	for _, g := range m.Groups() {
		names = append(names, g.Name())
	}
	assert.Equal(t, []string{"/a", "/b", "/d"}, names)
	assert.Equal(t, int64(3), managedRunning.Load(), "the old /b and /c watchers stopped")

	obs.mu.Lock()
	assert.Equal(t, []string{"/c"}, obs.stopped, "only the dropped group's gauges go")
	obs.mu.Unlock()
}

func TestManager_DiscardStopsOnlyNewGroups(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	registerManaged()
	m := NewManager(quiet)
	defer m.Close()
	gen1, err := m.Prepare([]GroupSpec{managedSpec("/a", "10.1.1.0/24")})
	require.NoError(t, err)
	gen1.Activate()
	a1, _ := m.Group("/a")

	gen2, err := m.Prepare([]GroupSpec{managedSpec("/a", "10.5.5.0/24"), managedSpec("/e", "10.6.6.0/24")})
	require.NoError(t, err)
	assert.Equal(t, int64(3), managedRunning.Load())
	gen2.Discard()
	assert.Equal(t, int64(1), managedRunning.Load(), "a failed reload leaves only the live watcher")
	a, _ := m.Group("/a")
	assert.Same(t, a1, a)
	assert.Equal(t, []string{"10.1.1.1:80"}, addrs(a.State()))
}

func TestManager_RefreshByName(t *testing.T) {
	registerManaged()
	m := NewManager(quiet)
	defer m.Close()
	gen, err := m.Prepare([]GroupSpec{managedSpec("/a", "10.1.1.0/24")})
	require.NoError(t, err)
	gen.Activate()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := m.Refresh(ctx, "/a")
	require.NoError(t, err)
	assert.EqualValues(t, 2, st.Refreshes)
	_, err = m.Refresh(ctx, "/nope")
	assert.ErrorIs(t, err, ErrUnknownGroup)
}

func TestManager_RejectsDuplicateAndUnknownGroups(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	registerManaged()
	m := NewManager(quiet)
	defer m.Close()
	_, err := m.Prepare([]GroupSpec{managedSpec("/a", "10.1.1.0/24"), managedSpec("/a", "10.1.1.0/24")})
	assert.ErrorContains(t, err, "configured twice")
	_, err = m.Prepare([]GroupSpec{{Name: "/x", Config: config.DiscoveryConfig{Type: "eureka"}}})
	assert.True(t, errors.Is(err, ErrNotCompiled))
	assert.Zero(t, managedRunning.Load(), "nothing left running")
}

func TestManager_KubernetesNeedsTheBuildTag(t *testing.T) {
	_, err := NewSource(&config.DiscoveryConfig{Type: config.DiscoveryKubernetes}, Env{})
	if err == nil {
		t.Skip("this test binary was built with Kubernetes discovery")
	}
	assert.ErrorIs(t, err, ErrNotCompiled)
	assert.Contains(t, err.Error(), "-tags kubernetes")
}

func TestManager_InitialWaitIsBounded(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	m := NewManager(quiet, WithInitialWait(50*time.Millisecond))
	src := newFakeSource() // never answers
	typ := fmt.Sprintf("silent-%d", silentTypes.Add(1))
	Register(typ, func(*config.DiscoveryConfig, Env) (Source, error) { return src, nil })
	start := time.Now()
	gen, err := m.Prepare([]GroupSpec{{Name: "/s", Config: config.DiscoveryConfig{Type: typ, MaxInstances: 1}}})
	require.NoError(t, err)
	assert.Less(t, time.Since(start), time.Second)
	g, _ := gen.Group("/s")
	assert.True(t, g.State().Static, "a slow registry leaves the static backends serving")
	gen.Activate()
	m.Close()
	_, err = m.Prepare(nil)
	assert.Error(t, err, "closed")
}
