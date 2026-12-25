package quota

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRolling_BucketsAndReset(t *testing.T) {
	p := mustPeriod(t, "rolling_24h", "UTC")
	at := time.Date(2026, 6, 1, 10, 20, 0, 0, time.UTC)
	ws := p.Windows(at)
	require.Len(t, ws, 24)
	assert.Equal(t, time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), ws[23].Start)
	assert.Equal(t, time.Date(2026, 5, 31, 11, 0, 0, 0, time.UTC), ws[0].Start)

	counts := make([]int64, 24)
	counts[2], counts[23] = 3, 2 // 5 used of 5
	// Room for one more once bucket 2 (started 13:00 yesterday) drops out
	// at 13:00 today.
	assert.Equal(t, time.Date(2026, 6, 1, 13, 0, 0, 0, time.UTC), p.Reset(at, counts, 5, 1))
	// With room left, the reset is when usage next goes down.
	assert.Equal(t, time.Date(2026, 6, 1, 13, 0, 0, 0, time.UTC), p.Reset(at, counts, 10, 1))
	// A cost over the limit never fits: the end of the current bucket.
	assert.Equal(t, time.Date(2026, 6, 1, 11, 0, 0, 0, time.UTC), p.Reset(at, counts, 5, 6))

	d := mustPeriod(t, "rolling_30d", "Europe/Istanbul")
	assert.Len(t, d.Windows(at), 30)
	assert.Equal(t, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), d.Windows(at)[29].Start, "UTC days, whatever the zone")
}
