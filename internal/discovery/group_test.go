package discovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	"gatekeeper/internal/config"
)

// fakeSource emits whatever the test sends on updates; a forced refresh
// re-emits onRefresh, when set.
type fakeSource struct {
	updates   chan Update
	onRefresh func() Update
	stopped   chan struct{}
}

func newFakeSource() *fakeSource {
	return &fakeSource{updates: make(chan Update), stopped: make(chan struct{})}
}

func (s *fakeSource) Run(ctx context.Context, refresh <-chan struct{}, emit func(Update)) {
	defer close(s.stopped)
	for {
		select {
		case <-ctx.Done():
			return
		case u := <-s.updates:
			emit(u)
		case <-refresh:
			if s.onRefresh != nil {
				emit(s.onRefresh())
			}
		}
	}
}

// send hands u to the group and waits until it's been handled.
func (s *fakeSource) send(t *testing.T, g *Group, u Update) {
	t.Helper()
	g.mu.Lock()
	tick := g.tick
	g.mu.Unlock()
	select {
	case s.updates <- u:
	case <-time.After(2 * time.Second):
		t.Fatal("the source isn't running")
	}
	select {
	case <-tick:
	case <-time.After(2 * time.Second):
		t.Fatal("the update was never handled")
	}
}

// recordingObserver remembers what it was told.
type recordingObserver struct {
	mu        sync.Mutex
	refreshed []bool
	changes   [][3]int
	empty     int
	rejected  map[string]int
	stopped   []string
}

func newRecordingObserver() *recordingObserver {
	return &recordingObserver{rejected: map[string]int{}}
}

func (o *recordingObserver) Refreshed(_, _ string, ok bool, _ time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refreshed = append(o.refreshed, ok)
}

func (o *recordingObserver) Changed(_, _ string, n, added, removed int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.changes = append(o.changes, [3]int{n, added, removed})
}

func (o *recordingObserver) EmptyRejected(string, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.empty++
}

func (o *recordingObserver) AddressRejected(_, _, reason string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.rejected[reason]++
}

func (o *recordingObserver) DNSLookup(string, string, time.Duration) {}
func (o *recordingObserver) Reconnected(string, string)              {}

func (o *recordingObserver) Stopped(group, _ string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stopped = append(o.stopped, group)
}

func testConfig(mod func(*config.DiscoveryConfig)) config.DiscoveryConfig {
	cfg := config.DiscoveryConfig{Type: "fake", MaxInstances: 100, AllowedCIDRs: []string{"10.0.0.0/8"}}
	if mod != nil {
		mod(&cfg)
	}
	return cfg
}

func startGroup(t *testing.T, cfg config.DiscoveryConfig, obs Observer) (*Group, *fakeSource) {
	t.Helper()
	src := newFakeSource()
	g, err := newGroup("/api", cfg, src, obs, log.New(&bytes.Buffer{}, "", 0))
	require.NoError(t, err)
	g.start()
	t.Cleanup(g.stop)
	return g, src
}

func insts(addrs ...string) []Instance {
	out := make([]Instance, len(addrs))
	for i, a := range addrs {
		out[i] = Instance{Address: a, Weight: 1}
	}
	return out
}

func addrs(st State) []string {
	out := make([]string, len(st.Instances))
	for i, inst := range st.Instances {
		out[i] = inst.Address
	}
	return out
}

func TestGroup_StartsOnStaticBackends(t *testing.T) {
	g, _ := startGroup(t, testConfig(nil), nil)
	st := g.State()
	assert.True(t, st.Static, "nothing discovered yet: the static backends serve")
	assert.Empty(t, st.Instances)
}

func TestGroup_ReplacesInstancesOnSuccess(t *testing.T) {
	obs := newRecordingObserver()
	g, src := startGroup(t, testConfig(nil), obs)
	src.send(t, g, Update{Instances: insts("10.0.0.2:80", "10.0.0.1:80")})
	st := g.State()
	assert.False(t, st.Static)
	assert.Equal(t, []string{"10.0.0.1:80", "10.0.0.2:80"}, addrs(st), "normalized: sorted")

	src.send(t, g, Update{Instances: insts("10.0.0.2:80", "10.0.0.3:80")})
	assert.Equal(t, []string{"10.0.0.2:80", "10.0.0.3:80"}, addrs(g.State()))

	status := g.Status()
	assert.EqualValues(t, 2, status.Refreshes)
	assert.Zero(t, status.Failures)
	assert.Empty(t, status.LastError)
	assert.False(t, status.LastSuccess.IsZero())
	assert.Equal(t, [][3]int{{2, 2, 0}, {2, 1, 1}}, obs.changes)
	assert.Equal(t, []bool{true, true}, obs.refreshed)
}

func TestGroup_ErrorKeepsTheLastKnownGoodSet(t *testing.T) {
	g, src := startGroup(t, testConfig(nil), nil)
	src.send(t, g, Update{Instances: insts("10.0.0.1:80")})
	src.send(t, g, Update{Err: errors.New("SERVFAIL")})
	st := g.State()
	assert.Equal(t, []string{"10.0.0.1:80"}, addrs(st))
	assert.False(t, st.Static, "without fallback_to_static the static backends stay out")
	status := g.Status()
	assert.Equal(t, "SERVFAIL", status.LastError)
	assert.EqualValues(t, 1, status.Failures)

	src.send(t, g, Update{Instances: insts("10.0.0.1:80")})
	assert.Empty(t, g.Status().LastError, "cleared by the next success")
}

func TestGroup_FallbackToStaticWhileFailing(t *testing.T) {
	g, src := startGroup(t, testConfig(func(c *config.DiscoveryConfig) { c.FallbackToStatic = true }), nil)
	src.send(t, g, Update{Instances: insts("10.0.0.1:80")})
	assert.False(t, g.State().Static)
	src.send(t, g, Update{Err: errors.New("down")})
	st := g.State()
	assert.True(t, st.Static, "the static backends join in while discovery fails")
	assert.Equal(t, []string{"10.0.0.1:80"}, addrs(st), "next to the last known good set")
	src.send(t, g, Update{Instances: insts("10.0.0.1:80")})
	assert.False(t, g.State().Static)
}

func TestGroup_ErrorBeforeFirstSuccessServesStatic(t *testing.T) {
	g, src := startGroup(t, testConfig(nil), nil)
	src.send(t, g, Update{Err: errors.New("NXDOMAIN")})
	assert.True(t, g.State().Static)
}

func TestGroup_RefusesAnEmptyResult(t *testing.T) {
	obs := newRecordingObserver()
	g, src := startGroup(t, testConfig(nil), obs)
	src.send(t, g, Update{Instances: insts("10.0.0.1:80", "10.0.0.2:80")})
	src.send(t, g, Update{Instances: nil})
	assert.Equal(t, []string{"10.0.0.1:80", "10.0.0.2:80"}, addrs(g.State()), "an empty result never wipes a healthy set")
	status := g.Status()
	assert.EqualValues(t, 1, status.EmptyRejected)
	assert.Equal(t, ErrEmptyRefused.Error(), status.LastError)
	assert.Equal(t, 1, obs.empty)
	assert.Equal(t, []bool{true, false}, obs.refreshed)
}

func TestGroup_AllowEmptyEmptiesTheGroup(t *testing.T) {
	g, src := startGroup(t, testConfig(func(c *config.DiscoveryConfig) { c.AllowEmpty = true }), nil)
	src.send(t, g, Update{Instances: insts("10.0.0.1:80")})
	src.send(t, g, Update{Instances: nil})
	st := g.State()
	assert.Empty(t, st.Instances)
	assert.False(t, st.Static)
	assert.Zero(t, g.Status().EmptyRejected)
}

func TestGroup_ExpiredErrorCountsAsEmpty(t *testing.T) {
	g, src := startGroup(t, testConfig(nil), nil)
	src.send(t, g, Update{Instances: insts("10.0.0.1:80")})
	src.send(t, g, Update{Err: errors.New("NXDOMAIN"), Expired: true})
	assert.Equal(t, []string{"10.0.0.1:80"}, addrs(g.State()), "refused without allow_empty")
	assert.EqualValues(t, 1, g.Status().EmptyRejected)

	g2, src2 := startGroup(t, testConfig(func(c *config.DiscoveryConfig) { c.AllowEmpty = true }), nil)
	src2.send(t, g2, Update{Instances: insts("10.0.0.1:80")})
	src2.send(t, g2, Update{Err: errors.New("NXDOMAIN"), Expired: true})
	assert.Empty(t, g2.State().Instances, "past stale_ttl, allow_empty lets the set go")
	assert.Equal(t, "NXDOMAIN", g2.Status().LastError)
}

func TestGroup_CapsAtMaxInstances(t *testing.T) {
	g, src := startGroup(t, testConfig(func(c *config.DiscoveryConfig) { c.MaxInstances = 2 }), nil)
	src.send(t, g, Update{Instances: insts("10.0.0.4:80", "10.0.0.3:80", "10.0.0.2:80", "10.0.0.1:80")})
	assert.Equal(t, []string{"10.0.0.1:80", "10.0.0.2:80"}, addrs(g.State()), "the first max_instances, in address order")
}

func TestGroup_DropsRefusedAddresses(t *testing.T) {
	obs := newRecordingObserver()
	g, src := startGroup(t, testConfig(nil), obs)
	src.send(t, g, Update{Instances: insts("10.0.0.1:80", "169.254.169.254:80", "127.0.0.1:80", "192.168.0.1:80", "api.internal:80")})
	assert.Equal(t, []string{"10.0.0.1:80"}, addrs(g.State()))
	assert.Equal(t, map[string]uint64{RejectNotAllowed: 3, RejectNotIP: 1}, g.Status().Rejected)
	assert.Equal(t, map[string]int{RejectNotAllowed: 3, RejectNotIP: 1}, obs.rejected)

	src.send(t, g, Update{Instances: insts("169.254.169.254:80")})
	assert.Equal(t, []string{"10.0.0.1:80"}, addrs(g.State()), "all refused is empty, and refused too")
	assert.EqualValues(t, 1, g.Status().EmptyRejected)
}

func TestGroup_BlocksMetadataAddressesWithoutAllowedCIDRs(t *testing.T) {
	g, src := startGroup(t, testConfig(func(c *config.DiscoveryConfig) { c.AllowedCIDRs = nil }), nil)
	src.send(t, g, Update{Instances: insts("169.254.169.254:80", "[fd00:ec2::254]:80", "10.9.9.9:80")})
	assert.Equal(t, []string{"10.9.9.9:80"}, addrs(g.State()))
	assert.Equal(t, map[string]uint64{RejectBlocked: 2}, g.Status().Rejected)
}

func TestGroup_SubscribersSeeOnlyChanges(t *testing.T) {
	g, src := startGroup(t, testConfig(nil), nil)
	var (
		mu   sync.Mutex
		seen [][]string
	)
	current, cancel := g.Subscribe(func(st State) {
		mu.Lock()
		seen = append(seen, addrs(st))
		mu.Unlock()
	})
	assert.True(t, current.Static)
	src.send(t, g, Update{Instances: insts("10.0.0.1:80")})
	src.send(t, g, Update{Instances: insts("10.0.0.1:80")}) // no change
	src.send(t, g, Update{Instances: insts("10.0.0.2:80")})
	cancel()
	src.send(t, g, Update{Instances: insts("10.0.0.3:80")})
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, [][]string{{"10.0.0.1:80"}, {"10.0.0.2:80"}}, seen)
}

func TestGroup_RefreshWaitsForTheResult(t *testing.T) {
	g, src := startGroup(t, testConfig(nil), nil)
	src.onRefresh = func() Update { return Update{Instances: insts("10.0.0.7:80")} }
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := g.Refresh(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.0.7:80"}, addrs(st.State))
}

func TestGroup_RefreshGivesUpWithItsContext(t *testing.T) {
	g, _ := startGroup(t, testConfig(nil), nil) // never answers a refresh
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := g.Refresh(ctx)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestGroup_ChangesAreLoggedAsACompactDiff(t *testing.T) {
	var buf bytes.Buffer
	src := newFakeSource()
	g, err := newGroup("/api", testConfig(nil), src, nil, log.New(&buf, "", 0))
	require.NoError(t, err)
	g.start()
	defer g.stop()
	src.send(t, g, Update{Instances: insts("10.0.0.1:80", "10.0.0.2:80")})
	src.send(t, g, Update{Instances: insts("10.0.0.2:80", "10.0.0.3:80")})
	assert.Contains(t, buf.String(), "discovery: group /api (fake): instances changed: +10.0.0.1:80 +10.0.0.2:80 (2 now)")
	assert.Contains(t, buf.String(), "instances changed: +10.0.0.3:80 -10.0.0.1:80 (2 now)")

	// A flood of failures is rate limited.
	buf.Reset()
	for i := range 50 {
		src.send(t, g, Update{Err: fmt.Errorf("failure %d", i)})
	}
	assert.Less(t, bytes.Count(buf.Bytes(), []byte("\n")), 10)
}

func TestGroup_StopEndsTheSource(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	src := newFakeSource()
	g, err := newGroup("/api", testConfig(nil), src, nil, nil)
	require.NoError(t, err)
	g.start()
	g.stop()
	select {
	case <-src.stopped:
	default:
		t.Fatal("stop returned before the source did")
	}
	g.stop() // idempotent
}
