package mirror

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSampler_Percentages(t *testing.T) {
	const n = 200000
	for _, pct := range []float64{0, 1, 10, 50, 90, 100} {
		s := NewSampler(pct)
		hits := 0
		for range n {
			if s.Sample() {
				hits++
			}
		}
		got := float64(hits) / n * 100
		switch pct {
		case 0:
			assert.Zero(t, hits, "0%% mirrors nothing")
		case 100:
			assert.Equal(t, n, hits, "100%% mirrors everything")
		default:
			// Binomial standard deviation, in percent; 5 of them is a
			// generous bound that still catches a wrong threshold.
			sd := math.Sqrt(pct*(100-pct)/n) * 5
			assert.InDelta(t, pct, got, sd, "%g%%", pct)
		}
	}
}

func TestSampler_ClampsOutOfRange(t *testing.T) {
	assert.True(t, NewSampler(250).Sample())
	assert.False(t, NewSampler(-5).Sample())
	assert.False(t, NewSampler(math.NaN()).Sample())
}
