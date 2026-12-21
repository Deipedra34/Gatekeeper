package lb

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
)

// rampAt puts b's slow start at share f (0..1) of a one-hour ramp.
func rampAt(b *Backend, f float64) {
	now := time.Now().UnixNano()
	span := int64(time.Hour)
	b.slowFrom.Store(now - int64(f*float64(span)))
	b.slowUntil.Store(now - int64(f*float64(span)) + span)
}

func TestSlowStart_RampsANewBackendsShareUp(t *testing.T) {
	cases := []struct {
		factor   float64
		min, max float64 // expected share of picks for the ramping backend
	}{
		{0.0, 0.00, 0.01},
		{0.5, 0.15, 0.35}, // a candidate half the time: about a quarter of picks
		{0.9, 0.36, 0.52}, // about 45%
	}
	for _, tc := range cases {
		bs := backends(t, 2)
		p := newPool(config.LBRoundRobin, bs)
		rampAt(bs[1], tc.factor)
		assert.True(t, bs[1].Ramping())
		counts := countPicks(t, p, 4000, sameReq)
		share := float64(counts[bs[1]]) / 4000
		assert.GreaterOrEqual(t, share, tc.min, "factor %.1f", tc.factor)
		assert.LessOrEqual(t, share, tc.max, "factor %.1f", tc.factor)
	}
}

func TestSlowStart_EndsAndNeverStarvesThePool(t *testing.T) {
	bs := backends(t, 1)
	p := newPool(config.LBRoundRobin, bs)
	rampAt(bs[0], 0)
	b, err := p.Pick(req("10.0.0.1"), nil, nil)
	require.NoError(t, err, "a pool of only ramping backends still serves")
	assert.Same(t, bs[0], b)

	bs[0].SlowStart(time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	assert.False(t, bs[0].Ramping(), "the ramp ends")
	bs[0].SlowStart(0)
	assert.False(t, bs[0].Ramping(), "no slow start, no ramp")
}

func TestSetBackends_SwapsAtomicallyUnderLoad(t *testing.T) {
	setA, setB := backends(t, 3), backends(t, 2)
	valid := map[*Backend]bool{}
	for _, b := range append(append([]*Backend{}, setA...), setB...) {
		valid[b] = true
	}
	p := NewPool(PoolConfig{Route: "/r", Strategy: config.LBWeightedRoundRobin}, setA, nil, quiet)
	var stop atomic.Bool
	var wg sync.WaitGroup
	var bad atomic.Int32
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				b, err := p.Pick(req("10.0.0.1"), nil, nil)
				if err != nil || !valid[b] {
					bad.Add(1)
				}
			}
		}()
	}
	for i := range 2000 {
		if i%2 == 0 {
			p.SetBackends(setB)
		} else {
			p.SetBackends(setA)
		}
	}
	stop.Store(true)
	wg.Wait()
	assert.Zero(t, bad.Load(), "every pick saw one whole list or the other")

	p.SetBackends(setB)
	counts := countPicks(t, p, 20, sameReq)
	assert.Len(t, counts, 2)
	for b := range counts {
		assert.Contains(t, setB, b)
	}
}

func TestSetBackends_KeepsTheHashRingInStep(t *testing.T) {
	bs := backends(t, 3)
	p := newPool(config.LBIPHash, bs)
	first, _ := p.Pick(req("10.1.2.3"), nil, nil)
	var others []*Backend
	for _, b := range bs {
		if b != first {
			others = append(others, b)
		}
	}
	p.SetBackends(others)
	b, err := p.Pick(req("10.1.2.3"), nil, nil)
	require.NoError(t, err)
	assert.NotSame(t, first, b, "a removed backend is out of the ring")
}

func settingsBuilder(weight int) func(*Settings) (Settings, error) {
	return func(*Settings) (Settings, error) {
		return Settings{Weight: weight, Transport: http.DefaultTransport, DrainTimeout: time.Second}, nil
	}
}

func TestSet_DiscoveredBackendsSlowStartOnlyOnceLive(t *testing.T) {
	reg := NewRegistry()
	s := NewSet(reg, nil, quiet)
	target := mustURL(t, "http://10.0.0.1:80")
	b, err := s.Discovered("/r", target, time.Minute, settingsBuilder(1))
	require.NoError(t, err)
	assert.False(t, b.Ramping(), "the gateway's first backends take full traffic at once")
	s.Activate()

	b2, err := s.Discovered("/r", mustURL(t, "http://10.0.0.2:80"), time.Minute, settingsBuilder(2))
	require.NoError(t, err)
	assert.True(t, b2.Ramping(), "an instance discovered while live ramps up")
	assert.Equal(t, 2, b2.Settings().Weight)
	again, err := s.Discovered("/r", mustURL(t, "http://10.0.0.2:80"), time.Minute, settingsBuilder(2))
	require.NoError(t, err)
	assert.Same(t, b2, again)
	assert.Len(t, reg.Snapshot(), 2, "discovered backends are in the registry, for /metrics and the admin API")

	// A reload: the next set reuses the backend, health and all.
	next := NewSet(reg, s, quiet)
	reused, err := next.Discovered("/r", target, time.Minute, settingsBuilder(1))
	require.NoError(t, err)
	assert.Same(t, b, reused)
	next.Activate()
	s.Retire(next)
	assert.False(t, b.Draining())
	assert.Eventually(t, func() bool { return b2.Draining() }, time.Second, 10*time.Millisecond, "what the new set doesn't use drains")
}

func TestSet_RemoveDrainsInFlightWork(t *testing.T) {
	reg := NewRegistry()
	s := NewSet(reg, nil, quiet)
	s.Activate()
	b, err := s.Discovered("/r", mustURL(t, "http://10.0.0.1:80"), 0, settingsBuilder(1))
	require.NoError(t, err)
	release := b.Acquire()

	s.Remove(b)
	assert.True(t, b.Draining(), "no new traffic at once")
	assert.False(t, b.Available())
	require.Len(t, reg.Snapshot(), 1, "still listed while it drains")
	select {
	case <-b.Context().Done():
		t.Fatal("in-flight work was cancelled before the drain timeout")
	case <-time.After(50 * time.Millisecond):
	}
	release()
	assert.Eventually(t, func() bool { return len(reg.Snapshot()) == 0 }, 2*time.Second, 10*time.Millisecond, "forgotten once drained")

	s.Remove(b) // twice: a no-op
	s.Retire(nil)
}

func TestSet_RemoveCancelsStragglersAfterTheDrainTimeout(t *testing.T) {
	reg := NewRegistry()
	s := NewSet(reg, nil, quiet)
	s.Activate()
	b, err := s.Discovered("/r", mustURL(t, "http://10.0.0.1:80"), 0, func(*Settings) (Settings, error) {
		return Settings{Weight: 1, Transport: http.DefaultTransport, DrainTimeout: 30 * time.Millisecond}, nil
	})
	require.NoError(t, err)
	_ = b.Acquire() // never released
	s.Remove(b)
	select {
	case <-b.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the straggler was never cancelled")
	}
}
