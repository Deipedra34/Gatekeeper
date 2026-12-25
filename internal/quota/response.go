package quota

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"
)

// exceededBody is the JSON body of a 429 for an exceeded quota. It says
// which quota ran out and when it resets, never who the client is or
// anything about its credentials.
type exceededBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
	// Period and Group are the quota the request has to wait longest
	// for; Group is left out for the account-wide quota.
	Period            string          `json:"period"`
	Group             string          `json:"group,omitempty"`
	Limit             int64           `json:"limit"`
	Used              int64           `json:"used"`
	Cost              int64           `json:"cost"`
	Reset             time.Time       `json:"reset"`
	RetryAfterSeconds int64           `json:"retry_after_seconds"`
	Exceeded          []exceededQuota `json:"exceeded"`
}

type exceededQuota struct {
	Period string    `json:"period"`
	Group  string    `json:"group,omitempty"`
	Limit  int64     `json:"limit"`
	Used   int64     `json:"used"`
	Reset  time.Time `json:"reset"`
}

// retryAfter is the Retry-After value for a refused d: whole seconds
// until RetryAt, at least 1.
func retryAfter(d *Decision) int64 {
	secs := int64(math.Ceil(d.RetryAt().Sub(d.At).Seconds()))
	return max(secs, 1)
}

// WriteExceeded answers a request d refused: 429 Too Many Requests, with
// Retry-After pointing at the next reset that lets it through and a JSON
// body saying which quota ran out. A gRPC call gets plain text instead,
// which the GRPCErrors middleware turns into RESOURCE_EXHAUSTED with the
// text as grpc-message.
func WriteExceeded(w http.ResponseWriter, d *Decision, grpc bool) {
	last := d.Exceeded[0]
	for _, c := range d.Exceeded[1:] {
		if c.Reset.After(last.Reset) {
			last = c
		}
	}
	retry := retryAfter(d)
	w.Header().Set("Retry-After", strconv.FormatInt(retry, 10))
	msg := fmt.Sprintf("%s quota%s exceeded: %d of %d used; it resets at %s",
		last.Period, scopeSuffix(last.Scope), last.Used, last.Limit, last.Reset.UTC().Format(time.RFC3339))
	if grpc {
		http.Error(w, msg, http.StatusTooManyRequests)
		return
	}
	body := exceededBody{
		Error: "quota_exceeded", Message: msg, Period: last.Period, Group: groupName(last.Scope),
		Limit: last.Limit, Used: last.Used, Cost: d.Cost, Reset: last.Reset.UTC(), RetryAfterSeconds: retry,
	}
	for _, c := range d.Exceeded {
		body.Exceeded = append(body.Exceeded, exceededQuota{
			Period: c.Period, Group: groupName(c.Scope), Limit: c.Limit, Used: c.Used, Reset: c.Reset.UTC(),
		})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(body)
}

// groupName is scope as reports name it: "" for the account-wide quota.
func groupName(scope string) string {
	if scope == AccountScope {
		return ""
	}
	return scope
}
