package quota

import (
	"fmt"
	"net/http"
	"strconv"
)

// HeaderWarning is set on a response once a quota is past one of
// quotas.soft_limits, e.g. "85% of the monthly quota used (soft limit
// 80%)".
const HeaderWarning = "X-Quota-Warning"

// percentUsed is how much of c's limit is used once used units are.
func percentUsed(c Check, used int64) float64 {
	if c.Limit <= 0 {
		return 100
	}
	return float64(used) * 100 / float64(c.Limit)
}

// SetWarning adds X-Quota-Warning to h when, after the request (if it's
// counted), a quota covering it is at or past a soft limit: the quota
// most used, with the highest soft limit it has reached.
func (e *Engine) SetWarning(h http.Header, d *Decision, counted bool) {
	if len(e.cfg.SoftLimits) == 0 {
		return
	}
	var worst Check
	worstPct := -1.0
	for _, c := range d.Checks {
		used := c.Used
		if counted && d.Allowed() {
			used += d.Cost
		}
		if pct := percentUsed(c, used); pct > worstPct {
			worst, worstPct = c, pct
		}
	}
	reached := -1.0
	for _, t := range e.cfg.SoftLimits {
		if worstPct >= t {
			reached = t
		}
	}
	if reached < 0 {
		h.Del(HeaderWarning)
		return
	}
	h.Set(HeaderWarning, fmt.Sprintf("%s%% of the %s quota%s used (soft limit %s%%)",
		strconv.FormatFloat(min(worstPct, 100), 'f', 0, 64), worst.Period, scopeSuffix(worst.Scope),
		strconv.FormatFloat(reached, 'f', -1, 64)))
}

// crossed returns the soft limits, as percentages of c's limit, that
// usage going from before to after crossed.
func (e *Engine) crossed(c Check, before, after int64) []float64 {
	var out []float64
	for _, t := range e.cfg.SoftLimits {
		if percentUsed(c, before) < t && percentUsed(c, after) >= t {
			out = append(out, t)
		}
	}
	return out
}
