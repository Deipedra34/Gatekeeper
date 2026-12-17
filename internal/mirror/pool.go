// Package mirror holds the parts of request mirroring that don't depend
// on the proxy: the bounded worker pool mirrored requests run on, the
// copy of a forwarded request a mirror sends, sampling, the
// auto_disable guard, response comparison, redaction, and the ring
// buffer of recent mismatches.
//
// Mirroring is fire and forget. Nothing here ever blocks the request it
// copies, returns an error to it, or panics into it: a task that can't
// be queued is dropped and counted, and a task that panics is recovered
// and counted.
package mirror

import (
	"context"
	"sync"
	"sync/atomic"
)

// Task is one mirrored request's work. ctx is the pool's: it's cancelled
// when the pool is shut down, and never by the client's request.
type Task func(ctx context.Context)

// Pool runs Tasks on a fixed number of workers, from a bounded queue.
type Pool struct {
	tasks  chan Task
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// mu guards closed against Submit sending on a closed channel.
	mu     sync.RWMutex
	closed bool

	panics  atomic.Uint64
	dropped atomic.Uint64
	running atomic.Int64
	onPanic func(recovered any)
}

// PoolOption customises a Pool.
type PoolOption func(*Pool)

// WithPanicHandler calls fn with the value of every panic a task raises,
// after it has been recovered.
func WithPanicHandler(fn func(recovered any)) PoolOption {
	return func(p *Pool) { p.onPanic = fn }
}

// NewPool starts workers goroutines (at least one) serving a queue of
// queue tasks (at least one).
func NewPool(workers, queue int, opts ...PoolOption) *Pool {
	workers, queue = max(workers, 1), max(queue, 1)
	ctx, cancel := context.WithCancel(context.Background())
	p := &Pool{tasks: make(chan Task, queue), ctx: ctx, cancel: cancel}
	for _, opt := range opts {
		opt(p)
	}
	p.wg.Add(workers)
	for range workers {
		go p.work()
	}
	return p
}

func (p *Pool) work() {
	defer p.wg.Done()
	for t := range p.tasks {
		p.run(t)
	}
}

// run runs t, containing any panic it raises.
func (p *Pool) run(t Task) {
	defer func() {
		if v := recover(); v != nil {
			p.panics.Add(1)
			if p.onPanic != nil {
				p.onPanic(v)
			}
		}
	}()
	p.running.Add(1)
	defer p.running.Add(-1)
	t(p.ctx)
}

// Submit queues t without ever waiting: when the queue is full, t is
// dropped and counted (see Dropped) instead, and Submit reports false.
// It reports false, too, without counting a drop, once the pool is
// closed.
func (p *Pool) Submit(t Task) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return false
	}
	select {
	case p.tasks <- t:
		return true
	default:
		p.dropped.Add(1)
		return false
	}
}

// Dropped returns how many tasks Submit dropped because the queue was
// full.
func (p *Pool) Dropped() uint64 { return p.dropped.Load() }

// Depth returns how many tasks are queued, waiting for a worker.
func (p *Pool) Depth() int { return len(p.tasks) }

// Capacity returns the queue's size.
func (p *Pool) Capacity() int { return cap(p.tasks) }

// Running returns how many tasks workers are running right now.
func (p *Pool) Running() int { return int(p.running.Load()) }

// Closed reports whether the pool has stopped taking tasks.
func (p *Pool) Closed() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.closed
}

// Panics returns how many tasks have panicked.
func (p *Pool) Panics() uint64 { return p.panics.Load() }

// Close stops the pool taking tasks and lets the workers finish the ones
// queued and running, until ctx is done; then the context of those still
// running is cancelled, and those still queued run with it cancelled, so
// they end at once. It returns once every worker has exited: nil if they
// all finished in time, ctx's error otherwise. Calling it again waits
// the same way.
func (p *Pool) Close(ctx context.Context) error {
	p.stopTaking()

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		p.cancel()
		return nil
	case <-ctx.Done():
		p.cancel()
		<-done
		return ctx.Err()
	}
}

// stopTaking makes Submit refuse every task from now on.
func (p *Pool) stopTaking() {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.tasks)
	}
	p.mu.Unlock()
}

// Stop closes the pool, cancelling whatever is still running or queued
// straight away, and waits for its workers to exit.
func (p *Pool) Stop() {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = p.Close(ctx)
}
