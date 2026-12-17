package mirror

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Redacted replaces a value that may be a secret.
const Redacted = "[REDACTED]"

// Limits on what a mismatch record keeps, so neither the log nor the
// admin API can be made to hold much of anything a client sent.
const (
	maxRecordedPath        = 256
	maxRecordedHeaderValue = 128
	maxRecordedField       = 128
	// secretSegmentLen is the length from which an opaque path segment
	// (letters, digits, '-', '_', '.', '=', '~') is taken for a token or
	// an ID and redacted: /reset/<token>, /files/<signed-id>.
	secretSegmentLen = 24
)

// sensitiveResponseHeaders carry credentials in responses.
var sensitiveResponseHeaders = map[string]bool{
	"Set-Cookie":          true,
	"Set-Cookie2":         true,
	"Www-Authenticate":    true,
	"Proxy-Authenticate":  true,
	"Authentication-Info": true,
}

// BodySummary stands in for a body in a mismatch record: its size, and a
// short hash to tell whether two bodies are the same, never its content.
type BodySummary struct {
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

func summarize(r *Response) BodySummary {
	s := BodySummary{Size: r.Size, Truncated: r.Truncated}
	if !r.Truncated {
		sum := sha256.Sum256(r.Body)
		s.SHA256 = hex.EncodeToString(sum[:])[:16]
	}
	return s
}

// Diff is one mismatch, redacted: safe to log and to serve from the
// admin API. It never holds a body, a query string, or a credential.
type Diff struct {
	Time     time.Time `json:"time"`
	MirrorID string    `json:"mirror_id"`
	Route    string    `json:"route"`
	Backend  string    `json:"backend"`
	Variant  string    `json:"variant,omitempty"`
	Method   string    `json:"method"`
	// Path is the forwarded path, without the query, long opaque
	// segments redacted.
	Path    string       `json:"path"`
	Reasons []string     `json:"reasons"`
	Status  StatusPair   `json:"status"`
	Headers []HeaderDiff `json:"headers,omitempty"`
	// Fields are the paths of the JSON fields that differ.
	Fields      []string    `json:"fields,omitempty"`
	BodySkipped string      `json:"body_skipped,omitempty"`
	PrimaryBody BodySummary `json:"primary_body"`
	MirrorBody  BodySummary `json:"mirror_body"`
	Latency     LatencyPair `json:"latency_ms"`
}

// StatusPair is the primary's and the mirror's status code.
type StatusPair struct {
	Primary int `json:"primary"`
	Mirror  int `json:"mirror"`
}

// LatencyPair is the primary's and the mirror's latency, in
// milliseconds, and the mirror's minus the primary's.
type LatencyPair struct {
	Primary float64 `json:"primary"`
	Mirror  float64 `json:"mirror"`
	Delta   float64 `json:"delta"`
}

// DiffInfo is what a mismatch record needs besides the comparison.
type DiffInfo struct {
	MirrorID, Route, Backend, Variant, Method, Path string
}

// NewDiff records res, a mismatch between primary and mirror, redacted.
func NewDiff(info DiffInfo, primary, mirror *Response, res Result) Diff {
	d := Diff{
		Time:        time.Now().UTC(),
		MirrorID:    info.MirrorID,
		Route:       info.Route,
		Backend:     info.Backend,
		Variant:     info.Variant,
		Method:      info.Method,
		Path:        RedactPath(info.Path),
		Reasons:     append([]string(nil), res.Reasons...),
		Status:      StatusPair{Primary: primary.Status, Mirror: mirror.Status},
		BodySkipped: res.BodySkipped,
		PrimaryBody: summarize(primary),
		MirrorBody:  summarize(mirror),
		Latency: LatencyPair{
			Primary: ms(primary.Latency),
			Mirror:  ms(mirror.Latency),
			Delta:   ms(res.LatencyDelta),
		},
	}
	for _, h := range res.Headers {
		d.Headers = append(d.Headers, HeaderDiff{
			Name:    h.Name,
			Primary: redactHeaderValue(h.Name, h.Primary),
			Mirror:  redactHeaderValue(h.Name, h.Mirror),
		})
	}
	for _, f := range res.Fields {
		d.Fields = append(d.Fields, truncate(f, maxRecordedField))
	}
	return d
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// redactHeaderValue hides the value of a credential-carrying header,
// and caps any other.
func redactHeaderValue(name, value string) string {
	if value == "" {
		return ""
	}
	canonical := http.CanonicalHeaderKey(name)
	if sensitiveResponseHeaders[canonical] || IsCredentialHeader(canonical) {
		return Redacted
	}
	return truncate(value, maxRecordedHeaderValue)
}

// RedactPath drops the query and redacts long opaque segments, which
// are likely tokens or signed IDs.
func RedactPath(path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if len(s) >= secretSegmentLen && opaque(s) {
			segs[i] = Redacted
		}
	}
	return truncate(strings.Join(segs, "/"), maxRecordedPath)
}

func opaque(s string) bool {
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == '=' || c == '~' || c == '%'
		if !ok {
			return false
		}
	}
	return true
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// Summary renders d as one log line: names, codes, sizes, and hashes,
// never a header value that might be a secret, and never a body.
func (d Diff) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "mirror: mismatch on route %s, backend %s: %s %s reasons=%s status=%d/%d latency_delta=%.1fms mirror_id=%s",
		d.Route, d.Backend, d.Method, d.Path, strings.Join(d.Reasons, ","), d.Status.Primary, d.Status.Mirror, d.Latency.Delta, d.MirrorID)
	if d.Variant != "" {
		b.WriteString(" variant=" + d.Variant)
	}
	if len(d.Headers) > 0 {
		names := make([]string, len(d.Headers))
		for i, h := range d.Headers {
			names[i] = h.Name
		}
		b.WriteString(" headers=" + strings.Join(names, ","))
	}
	if len(d.Fields) > 0 {
		shown := d.Fields
		if len(shown) > 5 {
			shown = shown[:5]
		}
		b.WriteString(" fields=" + strings.Join(shown, ","))
	}
	if d.BodySkipped != "" {
		b.WriteString(" body_skipped=" + d.BodySkipped)
	}
	fmt.Fprintf(&b, " body_size=%d/%d", d.PrimaryBody.Size, d.MirrorBody.Size)
	return b.String()
}
