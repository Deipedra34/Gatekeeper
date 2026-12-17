package mirror

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"gatekeeper/internal/config"
)

func compareConfig(body string, ignore ...string) *config.MirrorCompare {
	c := &config.MirrorCompare{Enabled: true, Body: body, IgnoreFields: ignore, Headers: []string{"Content-Type", "x-version"}}
	c.MaxBodyBytes = 1024
	return c
}

func resp(status int, body string, kv ...string) *Response {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return &Response{Status: status, Header: h, Body: []byte(body), Size: int64(len(body)), Latency: 10 * time.Millisecond}
}

func TestNewComparer_OffWithoutCompare(t *testing.T) {
	assert.Nil(t, NewComparer(nil))
	assert.Nil(t, NewComparer(&config.MirrorCompare{}))
	assert.Zero(t, NewComparer(compareConfig("none")).MaxBody())
}

func TestCompare_Match(t *testing.T) {
	c := NewComparer(compareConfig("exact"))
	res := c.Compare(resp(200, "ok", "Content-Type", "text/plain"), resp(200, "ok", "Content-Type", "text/plain"))
	assert.True(t, res.Match())
	assert.False(t, res.Skipped())
}

func TestCompare_Status(t *testing.T) {
	c := NewComparer(compareConfig("none"))
	res := c.Compare(resp(200, ""), resp(500, ""))
	assert.Equal(t, []string{ReasonStatus}, res.Reasons)

	off := false
	cfg := compareConfig("none")
	cfg.Status = &off
	assert.True(t, NewComparer(cfg).Compare(resp(200, ""), resp(500, "")).Match(), "status comparison can be turned off")
}

func TestCompare_SelectedHeadersOnly(t *testing.T) {
	c := NewComparer(compareConfig("none"))
	res := c.Compare(
		resp(200, "", "Content-Type", "application/json", "X-Version", "1", "Date", "Mon"),
		resp(200, "", "Content-Type", "application/json", "X-Version", "2", "Date", "Tue"))
	assert.Equal(t, []string{ReasonHeader}, res.Reasons)
	assert.Equal(t, []HeaderDiff{{Name: "X-Version", Primary: "1", Mirror: "2"}}, res.Headers, "Date isn't compared")
}

func TestCompare_ExactBody(t *testing.T) {
	c := NewComparer(compareConfig("exact"))
	assert.Equal(t, []string{ReasonBody}, c.Compare(resp(200, `{"a":1,"b":2}`), resp(200, `{"b":2,"a":1}`)).Reasons,
		"exact means byte for byte")
}

func TestCompare_GzipBodiesAreInflated(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte("hello"))
	_ = zw.Close()
	c := NewComparer(compareConfig("exact"))
	res := c.Compare(resp(200, buf.String(), "Content-Encoding", "gzip"), resp(200, "hello"))
	assert.True(t, res.Match())

	res = c.Compare(resp(200, "xxxx", "Content-Encoding", "br"), resp(200, "hello"))
	assert.True(t, res.Skipped())
	assert.Equal(t, SkipEncoding, res.BodySkipped)
}

func TestCompare_TruncatedBodiesAreSkipped(t *testing.T) {
	c := NewComparer(compareConfig("exact"))
	big := resp(200, "abc")
	big.Truncated = true
	res := c.Compare(resp(200, "abc"), big)
	assert.True(t, res.Skipped())
	assert.Equal(t, SkipBodyTooLarge, res.BodySkipped)

	res = c.Compare(resp(500, "abc"), big)
	assert.False(t, res.Match(), "a status mismatch still counts")
	assert.False(t, res.Skipped())
}

func TestCompare_Latency(t *testing.T) {
	cfg := compareConfig("none")
	cfg.LatencyThreshold.Duration = 50 * time.Millisecond
	c := NewComparer(cfg)
	p, m := resp(200, ""), resp(200, "")
	m.Latency = 100 * time.Millisecond
	res := c.Compare(p, m)
	assert.Equal(t, 90*time.Millisecond, res.LatencyDelta)
	assert.Equal(t, []string{ReasonLatency}, res.Reasons)

	m.Latency = 40 * time.Millisecond
	assert.True(t, c.Compare(p, m).Match(), "within the threshold")
	assert.True(t, NewComparer(compareConfig("none")).Compare(p, resp(200, "")).Match(), "no threshold: latency is only recorded")
}

func TestCompare_SeveralReasonsAreSorted(t *testing.T) {
	c := NewComparer(compareConfig("exact"))
	res := c.Compare(resp(200, "a", "X-Version", "1"), resp(404, "b", "X-Version", "2"))
	assert.Equal(t, []string{ReasonBody, ReasonHeader, ReasonStatus}, res.Reasons)
}
