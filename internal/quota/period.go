// Package quota counts and enforces usage quotas: the total number of
// requests (or, with weighted costs, units) a client may use per hour,
// day, or month, or per rolling 24 hours or 30 days. Counters live in
// the gateway's store, so every gateway instance sharing a Redis store
// counts against the same totals.
package quota

import (
	"fmt"
	"strconv"
	"time"

	"gatekeeper/internal/config"
)

// Window is one stretch of time a counter covers: [Start, End).
type Window struct {
	Start, End time.Time
	// ID identifies the window in counter keys. It's stable across
	// restarts and identical on every instance: a local date for daily
	// and monthly windows, the Unix time of the start otherwise.
	ID string
}

// Period is one kind of quota period, ready to place a time in its
// windows.
type Period struct {
	name string
	loc  *time.Location

	// bucket and buckets are set on a rolling period: its windows are
	// the last buckets buckets of bucket each, counted from the Unix
	// epoch.
	bucket  time.Duration
	buckets int
}

// NewPeriod returns the period called name (one of config.QuotaPeriods).
// Calendar periods follow loc; rolling ones don't depend on it.
func NewPeriod(name string, loc *time.Location) (Period, error) {
	if loc == nil {
		loc = time.UTC
	}
	p := Period{name: name, loc: loc}
	switch name {
	case config.QuotaHourly, config.QuotaDaily, config.QuotaMonthly:
	case config.QuotaRolling24h:
		p.bucket, p.buckets = time.Hour, 24
	case config.QuotaRolling30d:
		p.bucket, p.buckets = 24*time.Hour, 30
	default:
		return Period{}, fmt.Errorf("quota: unknown period %q", name)
	}
	return p, nil
}

// Name is the period's config name, e.g. "monthly".
func (p Period) Name() string { return p.name }

// Rolling reports whether p is a rolling period.
func (p Period) Rolling() bool { return p.buckets > 0 }

// Windows returns the windows whose counters make up p's usage at t,
// oldest first; requests made at t are counted in the last one. A
// calendar period has one window, a rolling period one per bucket.
func (p Period) Windows(t time.Time) []Window {
	if p.Rolling() {
		return p.rollingWindows(t)
	}
	return []Window{p.calendarWindow(t)}
}

// calendarWindow is the hour, day, or month containing t, on the wall
// clock of p's time zone.
//
// An hour starts at minute 0 on that clock. It's found by stepping back
// from t, not by building the time from its fields, so the hour repeated
// when DST ends is two windows, not one counted twice. A day runs from
// midnight to midnight, so one is 23 or 25 hours long when DST starts
// or ends during it; where a change skips midnight itself, the day
// starts when the clock jumps. A month runs from midnight on the 1st to
// midnight on the 1st of the next, so it's 28 to 31 days long, February
// included in leap years.
func (p Period) calendarWindow(t time.Time) Window {
	local := t.In(p.loc)
	switch p.name {
	case config.QuotaHourly:
		into := time.Duration(local.Minute())*time.Minute +
			time.Duration(local.Second())*time.Second + time.Duration(local.Nanosecond())
		start := local.Add(-into)
		return Window{Start: start, End: start.Add(time.Hour), ID: strconv.FormatInt(start.Unix(), 10)}
	case config.QuotaDaily:
		y, m, d := local.Date()
		start := time.Date(y, m, d, 0, 0, 0, 0, p.loc)
		return Window{Start: start, End: time.Date(y, m, d+1, 0, 0, 0, 0, p.loc), ID: start.Format("2006-01-02")}
	default: // config.QuotaMonthly
		y, m, _ := local.Date()
		start := time.Date(y, m, 1, 0, 0, 0, 0, p.loc)
		return Window{Start: start, End: time.Date(y, m+1, 1, 0, 0, 0, 0, p.loc), ID: start.Format("2006-01")}
	}
}

// Reset is when usage that doesn't leave room for cost more at t will:
// the end of the window, for a calendar period. counts are the windows'
// usage, in Windows' order, and limit the period's limit.
func (p Period) Reset(t time.Time, counts []int64, limit, cost int64) time.Time {
	if p.Rolling() {
		return p.rollingReset(t, counts, limit, cost)
	}
	return p.calendarWindow(t).End
}
