package apikeys

import (
	"net/netip"
	"time"
)

// maxFailureSources bounds how many addresses are tracked at once; the
// least recently seen go first.
const maxFailureSources = 10000

// failureLimiter counts failed key checks per source address in fixed
// windows. It's local to each instance: it slows guessing down, and a
// 256-bit secret does the rest.
type failureLimiter struct {
	max    int
	window time.Duration
	seen   *lru[failureCount]
}

type failureCount struct {
	n     int
	start time.Time
}

func newFailureLimiter(max int, window time.Duration) *failureLimiter {
	return &failureLimiter{max: max, window: window, seen: newLRU[failureCount](maxFailureSources)}
}

// source groups an IPv6 client by its /64, which one host has to itself.
func source(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is6() {
		if p, err := ip.Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

// blocked reports whether ip has used up its failures, and for how long
// it stays blocked.
func (l *failureLimiter) blocked(ip netip.Addr, now time.Time) (time.Duration, bool) {
	c, ok := l.seen.get(source(ip))
	if !ok || c.n < l.max {
		return 0, false
	}
	left := l.window - now.Sub(c.start)
	return left, left > 0
}

// record counts one failure from ip.
func (l *failureLimiter) record(ip netip.Addr, now time.Time) {
	key := source(ip)
	c, ok := l.seen.get(key)
	if !ok || now.Sub(c.start) >= l.window {
		c = failureCount{start: now}
	}
	c.n++
	l.seen.put(key, c)
}
