package quota

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustPeriod(t *testing.T, name, tz string) Period {
	t.Helper()
	loc, err := time.LoadLocation(tz)
	require.NoError(t, err)
	p, err := NewPeriod(name, loc)
	require.NoError(t, err)
	return p
}

func TestCalendar_MonthlyResetsOnTheFirstInItsTimezone(t *testing.T) {
	p := mustPeriod(t, "monthly", "Europe/Istanbul") // UTC+3
	// 2026-11-30 22:30 UTC is already December 1st in Istanbul.
	w := p.Windows(time.Date(2026, 11, 30, 22, 30, 0, 0, time.UTC))[0]
	assert.Equal(t, "2026-12", w.ID)
	assert.Equal(t, time.Date(2026, 11, 30, 21, 0, 0, 0, time.UTC), w.Start.UTC())
	assert.Equal(t, time.Date(2026, 12, 31, 21, 0, 0, 0, time.UTC), w.End.UTC())

	utc := mustPeriod(t, "monthly", "UTC")
	assert.Equal(t, "2026-11", utc.Windows(time.Date(2026, 11, 30, 22, 30, 0, 0, time.UTC))[0].ID)
}

func TestCalendar_MonthLengthsAndLeapYears(t *testing.T) {
	p := mustPeriod(t, "monthly", "UTC")
	for _, tc := range []struct {
		at   time.Time
		days int
	}{
		{time.Date(2028, 2, 10, 0, 0, 0, 0, time.UTC), 29}, // leap year
		{time.Date(2027, 2, 10, 0, 0, 0, 0, time.UTC), 28},
		{time.Date(2100, 2, 10, 0, 0, 0, 0, time.UTC), 28}, // not a leap year
		{time.Date(2000, 2, 10, 0, 0, 0, 0, time.UTC), 29}, // is
		{time.Date(2026, 4, 30, 23, 59, 59, 0, time.UTC), 30},
		{time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC), 31},
	} {
		w := p.Windows(tc.at)[0]
		assert.Equal(t, tc.days*24*int(time.Hour/time.Second), int(w.End.Sub(w.Start).Seconds()), tc.at.String())
		assert.False(t, tc.at.Before(w.Start))
		assert.True(t, tc.at.Before(w.End))
	}
	// Into the next year.
	w := p.Windows(time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC))[0]
	assert.Equal(t, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), w.End)
}

func TestCalendar_DailyAcrossDST(t *testing.T) {
	p := mustPeriod(t, "daily", "America/New_York")
	// DST starts 2026-03-08: a 23-hour day. Ends 2026-11-01: 25 hours.
	spring := p.Windows(time.Date(2026, 3, 8, 15, 0, 0, 0, time.UTC))[0]
	assert.Equal(t, 23*time.Hour, spring.End.Sub(spring.Start))
	assert.Equal(t, "2026-03-08", spring.ID)
	fall := p.Windows(time.Date(2026, 11, 1, 15, 0, 0, 0, time.UTC))[0]
	assert.Equal(t, 25*time.Hour, fall.End.Sub(fall.Start))
}

func TestCalendar_HourlyRepeatedHourIsTwoWindows(t *testing.T) {
	p := mustPeriod(t, "hourly", "America/New_York")
	// 01:30 EDT and 01:30 EST on 2026-11-01 are an hour apart.
	first := p.Windows(time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC))[0]
	second := p.Windows(time.Date(2026, 11, 1, 6, 30, 0, 0, time.UTC))[0]
	assert.NotEqual(t, first.ID, second.ID)
	assert.Equal(t, first.End, second.Start)
	assert.Equal(t, time.Hour, second.End.Sub(second.Start))
}

func TestCalendar_HourlyInHalfHourZone(t *testing.T) {
	p := mustPeriod(t, "hourly", "Asia/Kolkata") // UTC+5:30
	w := p.Windows(time.Date(2026, 6, 1, 10, 45, 0, 0, time.UTC))[0]
	assert.Equal(t, time.Date(2026, 6, 1, 10, 30, 0, 0, time.UTC), w.Start.UTC())
}

func TestCalendar_ResetIsTheWindowEnd(t *testing.T) {
	p := mustPeriod(t, "daily", "UTC")
	at := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	assert.Equal(t, time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC), p.Reset(at, []int64{5}, 5, 1).UTC())
}

func TestNewPeriod_Unknown(t *testing.T) {
	_, err := NewPeriod("weekly", nil)
	assert.Error(t, err)
}
