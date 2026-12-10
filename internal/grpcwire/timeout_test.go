package grpcwire

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseTimeout(t *testing.T) {
	for s, want := range map[string]time.Duration{
		"1H":        time.Hour,
		"2M":        2 * time.Minute,
		"30S":       30 * time.Second,
		"250m":      250 * time.Millisecond,
		"100u":      100 * time.Microsecond,
		"5n":        5,
		"0m":        0,
		"99999999H": maxDuration, // clamped, not overflowed
	} {
		got, err := ParseTimeout(s)
		require.NoError(t, err, s)
		assert.Equal(t, want, got, s)
	}
	for _, s := range []string{"", "1", "S", "1s", "-1S", "1.5S", "123456789S", " 1S", "1 S"} {
		_, err := ParseTimeout(s)
		assert.Error(t, err, "%q", s)
	}
}

func TestFormatTimeout(t *testing.T) {
	assert.Equal(t, "1n", FormatTimeout(0))
	assert.Equal(t, "1n", FormatTimeout(-time.Second))
	assert.Equal(t, "5n", FormatTimeout(5))
	assert.Equal(t, "300000u", FormatTimeout(300*time.Millisecond))
	assert.Equal(t, "3600000m", FormatTimeout(time.Hour))
	assert.Equal(t, "2562048H", FormatTimeout(maxDuration), "the largest Duration, rounded up, without overflowing")
}

// A formatted timeout never comes out shorter than the deadline it
// carries, and never much longer.
func TestFormatTimeoutRoundsUp(t *testing.T) {
	for _, d := range []time.Duration{1, 999, time.Microsecond + 1, 123456789, 3*time.Second + 1, 47 * time.Hour, 1000 * time.Hour} {
		got, err := ParseTimeout(FormatTimeout(d))
		require.NoError(t, err)
		assert.GreaterOrEqual(t, got, d)
		assert.LessOrEqual(t, got-d, d/1000000+time.Nanosecond*1000, "within the unit's precision")
		assert.LessOrEqual(t, len(FormatTimeout(d)), maxTimeoutDigits+1)
	}
}
