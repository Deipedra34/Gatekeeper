package quota

import (
	"net/http"
	"strconv"
)

// The response headers of a route with a quota.
const (
	// HeaderLimit is the limit of the quota with the least room left.
	HeaderLimit = "X-Quota-Limit"
	// HeaderRemaining is what's left of it after this request.
	HeaderRemaining = "X-Quota-Remaining"
	// HeaderReset is when it next resets, in Unix seconds.
	HeaderReset = "X-Quota-Reset"
	// HeaderPeriod names its period, and HeaderGroup its group, when it's
	// a group's quota.
	HeaderPeriod = "X-Quota-Period"
	HeaderGroup  = "X-Quota-Group"
)

// SetHeaders describes d's binding quota (see Decision.Binding) in h.
// counted says whether the request uses quota, so Remaining is what's
// left after it: a request that doesn't count (a failed one, by default)
// leaves it where it was.
func SetHeaders(h http.Header, d *Decision, counted bool) {
	c, ok := d.Binding()
	if !ok {
		return
	}
	used := c.Used
	if counted && d.Allowed() {
		used += d.Cost
	}
	h.Set(HeaderLimit, strconv.FormatInt(c.Limit, 10))
	h.Set(HeaderRemaining, strconv.FormatInt(max(0, c.Limit-used), 10))
	h.Set(HeaderReset, strconv.FormatInt(c.Reset.Unix(), 10))
	h.Set(HeaderPeriod, c.Period)
	if g := groupName(c.Scope); g != "" {
		h.Set(HeaderGroup, g)
	} else {
		h.Del(HeaderGroup)
	}
}
