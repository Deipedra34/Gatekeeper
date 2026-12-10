package proxy

import (
	"errors"
	"sync"
	"time"

	"gatekeeper/internal/config"
)

// errMessageRate ends a call whose client sent messages faster than
// stream_message_rate allows.
var errMessageRate = errors.New("stream message rate exceeded")

// messageBucket is a token bucket over one call's client messages. Only
// the goroutine relaying the client's messages uses it.
type messageBucket struct {
	rate, burst, tokens float64
	last                time.Time
}

func newMessageBucket(r *config.MessageRate, now time.Time) *messageBucket {
	if r == nil {
		return nil
	}
	return &messageBucket{rate: r.MessagesPerSecond, burst: float64(r.Burst), tokens: float64(r.Burst), last: now}
}

// allow takes a token for one message at now, if there is one.
func (b *messageBucket) allow(now time.Time) bool {
	b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// errStreamIdle ends a call no message crossed for stream_idle_timeout.
var errStreamIdle = errors.New("deadline exceeded: no message crossed the stream for longer than the gateway's stream_idle_timeout")

// touch records activity on the call: a message went one way or the
// other.
func (c *grpcCall) touch() { c.lastActive.Store(time.Now().UnixNano()) }

// watchIdle ends the call once it has been idle for timeout. It uses one
// timer, re-armed for whatever is left of the timeout each time it fires
// on a call that saw activity meanwhile, and no goroutine.
func (c *grpcCall) watchIdle(timeout time.Duration) (stop func()) {
	c.touch()
	var mu sync.Mutex
	var timer *time.Timer
	stopped := false
	mu.Lock()
	timer = time.AfterFunc(timeout, func() {
		idle := time.Since(time.Unix(0, c.lastActive.Load()))
		if idle >= timeout {
			c.cancel(errStreamIdle)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if !stopped {
			timer.Reset(timeout - idle)
		}
	})
	mu.Unlock()
	return func() {
		mu.Lock()
		defer mu.Unlock()
		stopped = true
		timer.Stop()
	}
}
