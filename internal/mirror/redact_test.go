package mirror

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const secretBody = `{"card":"4111111111111111","token":"sk_live_abcdef"}`

func mismatch() Diff {
	primary := resp(200, secretBody, "Set-Cookie", "session=supersecret", "X-Version", "1")
	shadow := resp(500, `{"card":"4111111111111111","token":"sk_live_zzz"}`, "Set-Cookie", "session=othersecret", "X-Version", "2")
	shadow.Latency = 30 * time.Millisecond
	res := Result{
		Reasons: []string{ReasonBody, ReasonHeader, ReasonStatus},
		Headers: []HeaderDiff{
			{Name: "Set-Cookie", Primary: "session=supersecret", Mirror: "session=othersecret"},
			{Name: "X-Version", Primary: "1", Mirror: "2"},
		},
		Fields:       []string{"token"},
		LatencyDelta: 20 * time.Millisecond,
	}
	return NewDiff(DiffInfo{
		MirrorID: "m-1", Route: "/api", Backend: "http://shadow:9000", Method: "GET",
		Path: "/api/reset/eyJhbGciOiJIUzI1NiJ9abcdefghijkl/confirm?token=sk_live_query",
	}, primary, shadow, res)
}

func TestNewDiff_RedactsSecrets(t *testing.T) {
	d := mismatch()
	raw, err := json.Marshal(d)
	require.NoError(t, err)
	s := string(raw)
	for _, secret := range []string{"supersecret", "othersecret", "4111111111111111", "sk_live", "eyJhbGciOiJIUzI1NiJ9"} {
		assert.NotContains(t, s, secret)
	}
	assert.Equal(t, "/api/reset/[REDACTED]/confirm", d.Path, "no query, no opaque token segment")
	assert.Equal(t, Redacted, d.Headers[0].Primary)
	assert.Equal(t, Redacted, d.Headers[0].Mirror)
	assert.Equal(t, "1", d.Headers[1].Primary, "ordinary header values stay")
	assert.Equal(t, int64(len(secretBody)), d.PrimaryBody.Size)
	assert.Len(t, d.PrimaryBody.SHA256, 16)
	assert.NotEqual(t, d.PrimaryBody.SHA256, d.MirrorBody.SHA256)
	assert.Equal(t, StatusPair{Primary: 200, Mirror: 500}, d.Status)
	assert.InDelta(t, 20.0, d.Latency.Delta, 0.001)
}

func TestDiffSummary_HasNoValues(t *testing.T) {
	line := mismatch().Summary()
	for _, secret := range []string{"supersecret", "4111111111111111", "sk_live", "\"1\""} {
		assert.NotContains(t, line, secret)
	}
	assert.Contains(t, line, "route /api")
	assert.Contains(t, line, "reasons=body,header,status")
	assert.Contains(t, line, "status=200/500")
	assert.Contains(t, line, "headers=Set-Cookie,X-Version")
	assert.Contains(t, line, "fields=token")
	assert.Contains(t, line, "mirror_id=m-1")
	assert.False(t, strings.Contains(line, "\n"))
}

func TestRedactPath(t *testing.T) {
	assert.Equal(t, "/api/users/42", RedactPath("/api/users/42?api_key=x"))
	assert.Equal(t, "/files/[REDACTED]", RedactPath("/files/AbCdEfGhIjKlMnOpQrStUvWxYz012345"))
	assert.Equal(t, "/a/short-segment", RedactPath("/a/short-segment#frag"))
	long := "/" + strings.Repeat("a/", 300)
	assert.LessOrEqual(t, len(RedactPath(long)), maxRecordedPath+3)
}

func TestDiffRing_KeepsTheNewestNewestFirst(t *testing.T) {
	r := NewDiffRing(3)
	assert.Empty(t, r.Snapshot())
	for _, id := range []string{"1", "2", "3", "4", "5"} {
		r.Add(Diff{MirrorID: id})
	}
	ids := func(ds []Diff) []string {
		var out []string
		for _, d := range ds {
			out = append(out, d.MirrorID)
		}
		return out
	}
	assert.Equal(t, []string{"5", "4", "3"}, ids(r.Snapshot()))
	assert.EqualValues(t, 5, r.Total())

	bigger := r.Resized(5)
	assert.Equal(t, []string{"5", "4", "3"}, ids(bigger.Snapshot()))
	smaller := r.Resized(2)
	assert.Equal(t, []string{"5", "4"}, ids(smaller.Snapshot()))
	assert.Same(t, r, r.Resized(3))
}

func TestCaptureBody_KeepsACappedCopyAndPassesEverythingThrough(t *testing.T) {
	var kept []byte
	var size int64
	var truncated bool
	body := CaptureBody(nopCloser{strings.NewReader("hello world")}, 5, func(k []byte, s int64, tr bool) {
		kept, size, truncated = k, s, tr
	})
	all := make([]byte, 0, 32)
	buf := make([]byte, 3)
	for {
		n, err := body.Read(buf)
		all = append(all, buf[:n]...)
		if err != nil {
			break
		}
	}
	require.NoError(t, body.Close())
	assert.Equal(t, "hello world", string(all), "the client gets every byte")
	assert.Equal(t, "hello", string(kept))
	assert.EqualValues(t, 11, size)
	assert.True(t, truncated)
}

func TestCaptureBody_ClosedEarlyCountsAsTruncated(t *testing.T) {
	var truncated bool
	body := CaptureBody(nopCloser{strings.NewReader("hello")}, 100, func(_ []byte, _ int64, tr bool) { truncated = tr })
	_, _ = body.Read(make([]byte, 2))
	_ = body.Close()
	assert.True(t, truncated, "a body the client stopped reading isn't the whole body")
}

type nopCloser struct{ *strings.Reader }

func (nopCloser) Close() error { return nil }
