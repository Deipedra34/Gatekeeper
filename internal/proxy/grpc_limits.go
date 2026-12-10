package proxy

import (
	"errors"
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
