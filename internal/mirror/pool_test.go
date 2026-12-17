package mirror

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

// checkLeaks fails t if goroutines it started are still running once
// every other cleanup has run.
func checkLeaks(t *testing.T) {
	t.Helper()
	ignore := goleak.IgnoreCurrent()
	t.Cleanup(func() { goleak.VerifyNone(t, ignore) })
}

func TestPool_RunsTasksOnItsWorkers(t *testing.T) {
	checkLeaks(t)
	p := NewPool(3, 10)
	defer p.Stop()

	var wg sync.WaitGroup
	var ran atomic.Int32
	for range 10 {
		wg.Add(1)
		require.True(t, p.Submit(func(context.Context) {
			defer wg.Done()
			ran.Add(1)
		}))
	}
	wg.Wait()
	assert.EqualValues(t, 10, ran.Load())
	assert.Zero(t, p.Dropped())
}

func TestPool_NeverRunsMoreThanItsWorkers(t *testing.T) {
	checkLeaks(t)
	p := NewPool(2, 20)
	defer p.Stop()

	var running, peak atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		p.Submit(func(context.Context) {
			defer wg.Done()
			n := running.Add(1)
			for {
				old := peak.Load()
				if n <= old || peak.CompareAndSwap(old, n) {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
			running.Add(-1)
		})
	}
	wg.Wait()
	assert.LessOrEqual(t, peak.Load(), int32(2))
}

func TestPool_FullQueueDropsWithoutBlocking(t *testing.T) {
	checkLeaks(t)
	p := NewPool(1, 2)
	release := make(chan struct{})
	started := make(chan struct{})
	defer func() {
		close(release)
		p.Stop()
	}()

	require.True(t, p.Submit(func(context.Context) {
		close(started)
		<-release
	}))
	<-started // the only worker is busy
	require.True(t, p.Submit(func(context.Context) { <-release }))
	require.True(t, p.Submit(func(context.Context) { <-release }))
	assert.Equal(t, 2, p.Depth())
	assert.Equal(t, 2, p.Capacity())
	assert.Equal(t, 1, p.Running())

	start := time.Now()
	for range 100 {
		assert.False(t, p.Submit(func(context.Context) { t.Error("a dropped task must never run") }))
	}
	assert.Less(t, time.Since(start), 50*time.Millisecond, "a full queue must never make Submit wait")
	assert.EqualValues(t, 100, p.Dropped())
}

func TestPool_ContainsPanics(t *testing.T) {
	checkLeaks(t)
	var recovered atomic.Value
	p := NewPool(1, 4, WithPanicHandler(func(v any) { recovered.Store(v) }))
	defer p.Stop()

	done := make(chan struct{})
	p.Submit(func(context.Context) { panic("shadow exploded") })
	p.Submit(func(context.Context) { close(done) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker died with the panicking task")
	}
	assert.EqualValues(t, 1, p.Panics())
	assert.Equal(t, "shadow exploded", recovered.Load())
}

func TestPool_CloseDrainsQueuedAndRunningTasks(t *testing.T) {
	checkLeaks(t)
	p := NewPool(1, 5)
	var finished atomic.Int32
	for range 5 {
		p.Submit(func(ctx context.Context) {
			select {
			case <-time.After(10 * time.Millisecond):
				finished.Add(1)
			case <-ctx.Done():
			}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, p.Close(ctx))
	assert.EqualValues(t, 5, finished.Load(), "every queued task finished before Close returned")
	assert.False(t, p.Submit(func(context.Context) {}), "a closed pool takes nothing")
	assert.True(t, p.Closed())
	assert.Zero(t, p.Dropped(), "refused after close isn't a queue-full drop")
}

func TestPool_CloseCancelsWhatOutlastsItsContext(t *testing.T) {
	checkLeaks(t)
	p := NewPool(1, 5)
	started := make(chan struct{})
	var cancelled atomic.Bool
	p.Submit(func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		cancelled.Store(true)
	})
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := p.Close(ctx)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.True(t, cancelled.Load(), "the running task saw its context cancelled")
}
