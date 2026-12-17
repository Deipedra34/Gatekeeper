package proxy

import (
	"math"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
)

// mirroredVariants sends 10 requests from each of the clients, waits
// until the mirror has compared them all, and returns the variant of
// every comparison recorded: the shadow answers differently from both
// variants, so each mirrored request leaves a mismatch record.
func mirroredVariants(t *testing.T, router *Router, clients ...string) []string {
	t.Helper()
	state := router.routes[0].mirror.state
	settled := func() uint64 {
		last := uint64(math.MaxUint64) // settled means unchanged across two looks
		require.Eventually(t, func() bool {
			_, n, _ := state.CompareCounts()
			if n == last && state.Pool().Depth() == 0 && state.Pool().Running() == 0 {
				return true
			}
			last = n
			return false
		}, 5*time.Second, 20*time.Millisecond)
		return last
	}
	before := settled()
	for _, ip := range clients {
		for range 10 {
			require.Equal(t, http.StatusOK, from(router, ip, "/api", nil).Code)
		}
	}
	after := settled()
	var variants []string
	for _, d := range state.Diffs().Snapshot()[:after-before] {
		variants = append(variants, d.Variant)
	}
	return variants
}

func splitMirrorRouter(t *testing.T, variants ...string) (*Router, string, string) {
	t.Helper()
	stable, canary := newVariantBackend(t, "stable"), newVariantBackend(t, "canary")
	shadow := newShadowBackend(t, "shadow", nil)
	rt := splitRoute(stable, canary, 50)
	rt.Mirror = compareSection(shadow.URL(), config.MirrorCompare{DiffBufferSize: 1000})
	rt.Mirror.Variants = variants
	router := newSplitRouter(t, 0, rt)
	return router, clientOn(t, router, "stable"), clientOn(t, router, "canary")
}

func TestMirror_SplitRouteMirrorsEveryVariantByDefault(t *testing.T) {
	checkLeaks(t)
	router, stableIP, canaryIP := splitMirrorRouter(t)
	assert.Nil(t, router.routes[0].mirror.variants)

	got := mirroredVariants(t, router, stableIP, canaryIP)
	require.Len(t, got, 20)
	assert.ElementsMatch(t, append(repeat("stable", 10), repeat("canary", 10)...), got)
}

func TestMirror_SplitRouteMirrorsOnlyTheListedVariants(t *testing.T) {
	checkLeaks(t)
	router, stableIP, canaryIP := splitMirrorRouter(t, "canary")

	got := mirroredVariants(t, router, stableIP, canaryIP)
	assert.Equal(t, repeat("canary", 10), got, "only requests the canary served are mirrored")
}

func repeat(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}
