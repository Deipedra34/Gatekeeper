package mirror

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"slices"
	"strings"
	"time"

	"gatekeeper/internal/config"
)

// Mismatch reasons: the "reason" label of
// gatekeeper_mirror_compare_mismatches_total, a fixed set.
const (
	ReasonStatus  = "status"
	ReasonHeader  = "header"
	ReasonBody    = "body"
	ReasonLatency = "latency"
)

// Reasons a body comparison was skipped.
const (
	// SkipBodyTooLarge: a body was longer than compare.max_body_bytes.
	SkipBodyTooLarge = "body_too_large"
	// SkipEncoding: a body came in a content coding other than gzip.
	SkipEncoding = "encoding"
)

// Comparer compares a mirrored response with the primary's, per a
// route's compare settings.
type Comparer struct {
	status           bool
	headers          []string
	body             string
	latencyThreshold time.Duration
	maxBody          int64
	// ignore are the json body's ignore_fields; nil compares every field.
	ignore *ignoreSet
}

// NewComparer compiles cfg; nil when comparison is off.
func NewComparer(cfg *config.MirrorCompare) *Comparer {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	c := &Comparer{
		status:           cfg.CompareStatus(),
		body:             cfg.EffectiveBody(),
		latencyThreshold: cfg.LatencyThreshold.Duration,
		maxBody:          cfg.MaxBodyBytes,
	}
	for _, h := range cfg.Headers {
		c.headers = append(c.headers, http.CanonicalHeaderKey(h))
	}
	if c.body == config.MirrorCompareBodyJSON && len(cfg.IgnoreFields) > 0 {
		c.ignore = newIgnoreSet(cfg.IgnoreFields)
	}
	return c
}

// MaxBody is how much of each body the comparer needs kept.
func (c *Comparer) MaxBody() int64 {
	if c.body == config.MirrorCompareBodyNone {
		return 0
	}
	return c.maxBody
}

// HeaderDiff is a compared header whose values differ.
type HeaderDiff struct {
	Name    string `json:"name"`
	Primary string `json:"primary"`
	Mirror  string `json:"mirror"`
}

// Result is the outcome of one comparison.
type Result struct {
	// Reasons are the mismatch reasons found, sorted; empty for a match.
	Reasons []string
	// BodySkipped says why the bodies weren't compared, if they weren't.
	BodySkipped string
	// Headers are the compared headers that differ, raw: redact them
	// before they go anywhere (see Redactor).
	Headers []HeaderDiff
	// Fields are the paths of the JSON fields that differ (json bodies).
	Fields []string
	// LatencyDelta is the mirror's latency minus the primary's.
	LatencyDelta time.Duration
}

// Match reports whether nothing compared differed.
func (r Result) Match() bool { return len(r.Reasons) == 0 }

// Skipped reports whether the comparison was inconclusive: nothing
// compared differed, but the bodies couldn't be compared.
func (r Result) Skipped() bool { return r.Match() && r.BodySkipped != "" }

// Compare compares mirror with primary.
func (c *Comparer) Compare(primary, mirror *Response) Result {
	res := Result{LatencyDelta: mirror.Latency - primary.Latency}
	if c.status && primary.Status != mirror.Status {
		res.Reasons = append(res.Reasons, ReasonStatus)
	}
	for _, name := range c.headers {
		p := strings.Join(primary.Header.Values(name), ", ")
		m := strings.Join(mirror.Header.Values(name), ", ")
		if p != m {
			res.Headers = append(res.Headers, HeaderDiff{Name: name, Primary: p, Mirror: m})
		}
	}
	if len(res.Headers) > 0 {
		res.Reasons = append(res.Reasons, ReasonHeader)
	}
	if c.body != config.MirrorCompareBodyNone {
		c.compareBody(primary, mirror, &res)
	}
	if t := c.latencyThreshold; t > 0 && (res.LatencyDelta > t || res.LatencyDelta < -t) {
		res.Reasons = append(res.Reasons, ReasonLatency)
	}
	slices.Sort(res.Reasons)
	return res
}

func (c *Comparer) compareBody(primary, mirror *Response, res *Result) {
	if primary.Truncated || mirror.Truncated {
		res.BodySkipped = SkipBodyTooLarge
		return
	}
	p, pok := c.decoded(primary)
	m, mok := c.decoded(mirror)
	switch {
	case !pok || !mok:
		res.BodySkipped = SkipEncoding
		return
	case p == nil || m == nil:
		res.BodySkipped = SkipBodyTooLarge
		return
	}
	if c.body == config.MirrorCompareBodyJSON {
		equal, fields, ok := compareJSON(p, m, c.ignore)
		if ok {
			if !equal {
				res.Reasons = append(res.Reasons, ReasonBody)
				res.Fields = fields
			}
			return
		}
		// Not JSON on one side or both: compared byte for byte instead.
	}
	if !bytes.Equal(p, m) {
		res.Reasons = append(res.Reasons, ReasonBody)
	}
}

// decoded returns r's body with its content coding removed: as is when
// it has none, inflated when it's gzip. ok is false for any other coding,
// and the body is nil when it inflates past the compare limit.
func (c *Comparer) decoded(r *Response) (body []byte, ok bool) {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding"))) {
	case "", "identity":
		return r.Body, true
	case "gzip", "x-gzip":
		if len(r.Body) == 0 {
			return []byte{}, true
		}
		zr, err := gzip.NewReader(bytes.NewReader(r.Body))
		if err != nil {
			return nil, false
		}
		defer zr.Close()
		out, _, truncated, err := ReadCapped(zr, c.maxBody)
		if err != nil {
			return nil, false
		}
		if truncated {
			return nil, true
		}
		return out, true
	}
	return nil, false
}
