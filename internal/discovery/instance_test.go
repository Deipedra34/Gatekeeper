package discovery

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNormalize_SortsDedupesAndFloorsWeights(t *testing.T) {
	got := Normalize([]Instance{
		{Address: "10.0.0.3:80", Weight: 0},
		{Address: "10.0.0.1:80", Weight: 5},
		{Address: "10.0.0.3:80", Weight: 9}, // a duplicate: the first wins
		{Address: "10.0.0.2:80", Weight: -2},
	})
	assert.Equal(t, []Instance{
		{Address: "10.0.0.1:80", Weight: 5},
		{Address: "10.0.0.2:80", Weight: 1},
		{Address: "10.0.0.3:80", Weight: 1},
	}, got)
}

func TestCompare_AddedRemovedAndChanged(t *testing.T) {
	old := Normalize([]Instance{
		{Address: "10.0.0.1:80", Weight: 1},
		{Address: "10.0.0.2:80", Weight: 1},
		{Address: "10.0.0.3:80", Weight: 1, Tags: []string{"a"}},
	})
	next := Normalize([]Instance{
		{Address: "10.0.0.2:80", Weight: 3},
		{Address: "10.0.0.3:80", Weight: 1, Tags: []string{"a"}},
		{Address: "10.0.0.4:80", Weight: 1},
	})
	d := Compare(old, next)
	assert.Equal(t, []Instance{{Address: "10.0.0.4:80", Weight: 1}}, d.Added)
	assert.Equal(t, []Instance{{Address: "10.0.0.1:80", Weight: 1}}, d.Removed)
	assert.Equal(t, []Instance{{Address: "10.0.0.2:80", Weight: 3}}, d.Changed)
	assert.False(t, d.Empty())
	assert.Equal(t, "+10.0.0.4:80 -10.0.0.1:80 ~10.0.0.2:80(w=3)", d.String())

	assert.True(t, Compare(next, next).Empty(), "the same set is no change")
	assert.True(t, Compare(nil, nil).Empty())
}

func TestCompare_MetadataAndTagChangesCount(t *testing.T) {
	old := []Instance{{Address: "10.0.0.1:80", Weight: 1, Metadata: map[string]string{"zone": "a"}}}
	next := []Instance{{Address: "10.0.0.1:80", Weight: 1, Metadata: map[string]string{"zone": "b"}}}
	assert.Len(t, Compare(old, next).Changed, 1)
	next = []Instance{{Address: "10.0.0.1:80", Weight: 1, Metadata: map[string]string{"zone": "a"}, Tags: []string{"x"}}}
	assert.Len(t, Compare(old, next).Changed, 1)
}

func TestDiffString_StaysCompact(t *testing.T) {
	var added []Instance
	for i := range 20 {
		added = append(added, Instance{Address: fmt.Sprintf("10.0.1.%d:80", i), Weight: 1})
	}
	s := Compare(nil, Normalize(added)).String()
	assert.Equal(t, maxDiffEntries, strings.Count(s, "+10."), s)
	assert.True(t, strings.HasSuffix(s, " +12 more"), s)
}
