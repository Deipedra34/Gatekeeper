package mirror

import (
	"bytes"
	"context"
	"log"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/circuitbreaker"
	"gatekeeper/internal/config"
)

func hubConfig(workers, queue int) config.RouteMirror {
	m := config.RouteMirror{Enabled: true, MaxConcurrent: workers, QueueSize: queue}
	m.Timeout.Duration = time.Second
	m.Compare = &config.MirrorCompare{Enabled: true, DiffBufferSize: 10}
	return m
}

func TestHub_ReloadKeepsUnchangedState(t *testing.T) {
	checkLeaks(t)
	h := NewHub(log.New(&bytes.Buffer{}, "", 0))
	defer h.Close()

	g1 := h.Prepare()
	s1 := g1.Route("/api", hubConfig(2, 8))
	cb1 := s1.Breaker("http://shadow", "k", func() *circuitbreaker.CircuitBreaker {
		return circuitbreaker.New(circuitbreaker.Config{FailureThreshold: 1}, nil, "")
	})
	g1.Activate()
	s1.Diffs().Add(Diff{MirrorID: "kept"})
	s1.CountCompare(Result{Reasons: []string{ReasonBody}})

	g2 := h.Prepare()
	s2 := g2.Route("/api", hubConfig(2, 8))
	cb2 := s2.Breaker("http://shadow", "k", func() *circuitbreaker.CircuitBreaker {
		t.Error("an unchanged breaker is reused, not rebuilt")
		return nil
	})
	g2.Activate()
	assert.Same(t, s1.Pool(), s2.Pool(), "same sizes: same pool")
	assert.Same(t, cb1, cb2)
	assert.Equal(t, "kept", s2.Diffs().Snapshot()[0].MirrorID)
	_, mismatches, _ := s2.CompareCounts()
	assert.EqualValues(t, 1, mismatches)
	got, ok := h.Route("/api")
	require.True(t, ok)
	assert.Same(t, s2, got)
}

func TestHub_ChangedPoolIsRetiredWithoutDroppingItsWork(t *testing.T) {
	checkLeaks(t)
	h := NewHub(log.New(&bytes.Buffer{}, "", 0))
	defer h.Close()

	g1 := h.Prepare()
	s1 := g1.Route("/api", hubConfig(1, 4))
	g1.Activate()

	release := make(chan struct{})
	var finished atomic.Int32
	for range 3 {
		require.True(t, s1.Pool().Submit(func(ctx context.Context) {
			select {
			case <-release:
				finished.Add(1)
			case <-ctx.Done():
			}
		}))
	}

	g2 := h.Prepare()
	s2 := g2.Route("/api", hubConfig(4, 16))
	g2.Activate()
	assert.NotSame(t, s1.Pool(), s2.Pool())
	assert.False(t, s1.Pool().Submit(func(context.Context) {}), "the old pool takes nothing new")

	close(release)
	assert.Eventually(t, func() bool { return finished.Load() == 3 }, 2*time.Second, 5*time.Millisecond,
		"the reload let every in-flight and queued mirrored request finish")
}

func TestHub_DiscardStopsOnlyItsOwnPools(t *testing.T) {
	checkLeaks(t)
	h := NewHub(log.New(&bytes.Buffer{}, "", 0))
	defer h.Close()
	g1 := h.Prepare()
	s1 := g1.Route("/api", hubConfig(1, 4))
	g1.Activate()

	g2 := h.Prepare()
	g2.Route("/api", hubConfig(1, 4))
	fresh := g2.Route("/other", hubConfig(1, 4))
	g2.Discard()
	assert.True(t, fresh.Pool().Closed())
	assert.False(t, s1.Pool().Closed(), "the live generation is untouched")
	live, _ := h.Route("/api")
	assert.Same(t, s1, live)
}

func TestHub_ShutdownDrainsThenCancels(t *testing.T) {
	checkLeaks(t)
	h := NewHub(log.New(&bytes.Buffer{}, "", 0))
	g := h.Prepare()
	s := g.Route("/api", hubConfig(1, 4))
	g.Activate()

	var quick atomic.Bool
	s.Pool().Submit(func(ctx context.Context) {
		time.Sleep(10 * time.Millisecond)
		quick.Store(true)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, h.Shutdown(ctx))
	assert.True(t, quick.Load(), "queued work finished within the window")

	h2 := NewHub(log.New(&bytes.Buffer{}, "", 0))
	g2 := h2.Prepare()
	s2 := g2.Route("/api", hubConfig(1, 4))
	g2.Activate()
	started := make(chan struct{})
	s2.Pool().Submit(func(ctx context.Context) {
		close(started)
		<-ctx.Done()
	})
	<-started
	short, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel2()
	assert.ErrorIs(t, h2.Shutdown(short), context.DeadlineExceeded, "work outlasting the window is cancelled")
}

func TestHub_LogsAutoDisableTransitions(t *testing.T) {
	var buf bytes.Buffer
	h := NewHub(log.New(&buf, "", 0))
	defer h.Close()
	cfg := hubConfig(1, 4)
	cfg.AutoDisable = guardConfig()
	cfg.AutoDisable.MinRequests = 1
	s := h.Prepare().Route("/api", cfg)
	s.Guard().RecordResult(true)
	assert.True(t, s.Guard().Paused())
	assert.Contains(t, buf.String(), "mirror: WARNING: route /api: mirroring paused for 5m0s: the error rate")
}

func TestHub_StatesForMetrics(t *testing.T) {
	h := NewHub(log.New(&bytes.Buffer{}, "", 0))
	defer h.Close()
	g := h.Prepare()
	s := g.Route("/api", hubConfig(1, 4))
	s.Breaker("http://b", "k", func() *circuitbreaker.CircuitBreaker {
		return circuitbreaker.New(circuitbreaker.Config{FailureThreshold: 1, OpenDuration: time.Minute}, nil, "")
	}).Report(false)
	s.Breaker("http://a", "k", func() *circuitbreaker.CircuitBreaker {
		return circuitbreaker.New(circuitbreaker.Config{FailureThreshold: 1}, nil, "")
	})
	g.Activate()
	states := h.States()
	require.Len(t, states, 1)
	assert.Equal(t, "/api", states[0].Route)
	require.Len(t, states[0].Breakers, 2)
	assert.Equal(t, "http://a", states[0].Breakers[0].Backend)
	assert.Equal(t, int(circuitbreaker.Open), states[0].Breakers[1].State)
}
