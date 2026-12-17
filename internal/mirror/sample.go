package mirror

import (
	"math"
	"math/rand/v2"
)

// Sampler picks the share of requests mirrored, independently and at
// random for each one. It's safe for concurrent use and allocates
// nothing; 0% and 100% don't even draw a random number.
type Sampler struct {
	all, none bool
	threshold uint64
}

// NewSampler returns a Sampler mirroring percent (0 to 100, clamped) of
// requests.
func NewSampler(percent float64) Sampler {
	switch {
	case percent >= 100:
		return Sampler{all: true}
	case percent <= 0 || math.IsNaN(percent):
		return Sampler{none: true}
	}
	return Sampler{threshold: uint64(percent / 100 * math.MaxUint64)}
}

// Sample reports whether this request is mirrored.
func (s Sampler) Sample() bool {
	switch {
	case s.all:
		return true
	case s.none:
		return false
	}
	return rand.Uint64() < s.threshold
}
