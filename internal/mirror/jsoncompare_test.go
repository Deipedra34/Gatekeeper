package mirror

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCompareJSON_IgnoresKeyOrderAndWhitespace(t *testing.T) {
	c := NewComparer(compareConfig("json"))
	res := c.Compare(resp(200, `{"a":1, "b":[1,2]}`), resp(200, "{\n \"b\": [1, 2],\n \"a\": 1\n}"))
	assert.True(t, res.Match())
}

func TestCompareJSON_NumbersAreExact(t *testing.T) {
	c := NewComparer(compareConfig("json"))
	res := c.Compare(resp(200, `{"n":12345678901234567890}`), resp(200, `{"n":12345678901234567891}`))
	assert.Equal(t, []string{ReasonBody}, res.Reasons)
	assert.Equal(t, []string{"n"}, res.Fields)
}

func TestCompareJSON_ReportsDifferingPaths(t *testing.T) {
	c := NewComparer(compareConfig("json"))
	res := c.Compare(
		resp(200, `{"user":{"name":"ann","age":30},"items":[{"id":1},{"id":2}],"gone":true}`),
		resp(200, `{"user":{"name":"bob","age":30},"items":[{"id":1},{"id":3}],"new":1}`))
	assert.Equal(t, []string{ReasonBody}, res.Reasons)
	assert.Equal(t, []string{"gone", "items[1].id", "new", "user.name"}, res.Fields)
	for _, f := range res.Fields {
		assert.NotContains(t, f, "ann", "paths only, never values")
		assert.NotContains(t, f, "bob")
	}
}

func TestCompareJSON_IgnoreFields(t *testing.T) {
	c := NewComparer(compareConfig("json", "updated_at", "data.id", "items.*.trace"))
	primary := `{"updated_at":"2026-01-01","data":{"id":"a1","name":"x","meta":{"updated_at":"t1"}},"items":[{"trace":"p","v":1}],"id":"root"}`
	same := `{"updated_at":"2026-12-17","data":{"id":"b9","name":"x","meta":{"updated_at":"t2"}},"items":[{"trace":"q","v":1}],"id":"root"}`
	assert.True(t, c.Compare(resp(200, primary), resp(200, same)).Match(),
		"bare names are ignored at any depth, dotted paths where they point, * matches any key or index")

	rootID := `{"updated_at":"x","data":{"id":"b9","name":"x","meta":{}},"items":[{"trace":"q","v":1}],"id":"other"}`
	res := c.Compare(resp(200, `{"updated_at":"y","data":{"id":"a1","name":"x","meta":{}},"items":[{"trace":"p","v":1}],"id":"root"}`), resp(200, rootID))
	assert.Equal(t, []string{"id"}, res.Fields, "data.id doesn't ignore id at the root")

	res = c.Compare(resp(200, `{"items":[{"trace":"a","v":1}]}`), resp(200, `{"items":[{"trace":"b","v":2}]}`))
	assert.Equal(t, []string{"items[0].v"}, res.Fields)
}

func TestCompareJSON_NotJSONFallsBackToExact(t *testing.T) {
	c := NewComparer(compareConfig("json"))
	assert.True(t, c.Compare(resp(200, "plain"), resp(200, "plain")).Match())
	res := c.Compare(resp(200, "plain"), resp(200, `{"a":1}`))
	assert.Equal(t, []string{ReasonBody}, res.Reasons)
	assert.Empty(t, res.Fields)
}

func TestCompareJSON_CapsFieldPaths(t *testing.T) {
	a, b := "{", "{"
	for i := range 30 {
		if i > 0 {
			a, b = a+",", b+","
		}
		a += `"k` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `":1`
		b += `"k` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `":2`
	}
	res := NewComparer(compareConfig("json")).Compare(resp(200, a+"}"), resp(200, b+"}"))
	assert.Len(t, res.Fields, maxFieldPaths)
}
