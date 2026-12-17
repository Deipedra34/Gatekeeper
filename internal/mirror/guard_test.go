package mirror

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
)

// fakeClock is a settable clock for guards.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func guardConfig() *config.MirrorAutoDisable {
	a := &config.MirrorAutoDisable{Enabled: true, ErrorRatePercent: 50, DropRatePercent: 30, MinRequests: 10}
	a.Window.Duration = time.Minute
	a.Cooldown.Duration = 5 * time.Minute
	return a
}

type guardEvents struct {
	mu     sync.Mutex
	events []string
}

func (e *guardEvents) record(paused bool, reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if paused {
		e.events = append(e.events, "paused:"+reason)
	} else {
		e.events = append(e.events, "resumed")
	}
}

func (e *guardEvents) list() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.events...)
}

func TestGuard_NilOrDisabledNeverPauses(t *testing.T) {
	var g *Guard
	g.RecordDropped()
	g.RecordResult(true)
	g.RecordQueued()
	assert.False(t, g.Paused())
	assert.Nil(t, NewGuard(nil, nil))
	assert.Nil(t, NewGuard(&config.MirrorAutoDisable{Enabled: false}, nil))
}

func TestGuard_PausesOnErrorRateThenResumesAfterCooldown(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	var ev guardEvents
	g := NewGuard(guardConfig(), ev.record, WithClock(clock.Now))

	for range 4 {
		g.RecordResult(false)
	}
	for range 4 {
		g.RecordResult(true)
	}
	assert.False(t, g.Paused(), "8 results is under min_requests")
	g.RecordResult(false)
	g.RecordResult(true) // 10 results, 5 failed: 50%
	assert.True(t, g.Paused())
	assert.Equal(t, []string{"paused:error_rate"}, ev.list())

	g.RecordResult(true) // ignored while paused
	clock.Advance(4 * time.Minute)
	assert.True(t, g.Paused(), "still cooling down")
	clock.Advance(time.Minute)
	assert.False(t, g.Paused(), "cooldown over")
	assert.Equal(t, []string{"paused:error_rate", "resumed"}, ev.list())
}

func TestGuard_PausesOnDropRate(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	var ev guardEvents
	g := NewGuard(guardConfig(), ev.record, WithClock(clock.Now))
	for range 7 {
		g.RecordQueued()
	}
	for range 2 {
		g.RecordDropped()
	}
	assert.False(t, g.Paused())
	g.RecordDropped() // 3 dropped of 10 chosen: 30%
	assert.True(t, g.Paused())
	assert.Equal(t, []string{"paused:drop_rate"}, ev.list())
}

func TestGuard_WindowsResetTheCounts(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	g := NewGuard(guardConfig(), nil, WithClock(clock.Now))
	for range 9 {
		g.RecordResult(true)
	}
	clock.Advance(time.Minute)
	g.RecordResult(true) // a new window: 1 failure of 1
	assert.False(t, g.Paused(), "failures from an older window don't count")
}

func TestGuard_HealthyTrafficNeverPauses(t *testing.T) {
	g := NewGuard(guardConfig(), nil)
	for range 1000 {
		g.RecordQueued()
		g.RecordResult(false)
	}
	require.False(t, g.Paused())
}
