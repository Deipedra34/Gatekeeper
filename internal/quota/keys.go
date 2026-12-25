package quota

import (
	"strings"
	"time"
)

// Counter keys are
//
//	quota:<period>:<window id>:<scope>:<client>
//
// where scope is "-" for the account-wide quota (quotas.tiers) and the
// group's name for a group's. The client comes last because it may hold
// colons itself ("jwt:alice", an IPv6 address); group names can't. With
// the period and window first, every client's usage in one window shares
// a prefix, which is what the usage export scans for.
const (
	counterPrefix = "quota:"
	// AccountScope names the account-wide quota in keys and reports.
	AccountScope = "-"
)

// expiryGrace keeps a counter a little past the end of its window: a
// request checked just before the boundary is still counted in the
// window it was checked in, and instances whose clocks differ a little
// agree on its final value.
const expiryGrace = time.Hour

func counterKey(period, window, scope, client string) string {
	return counterPrefix + period + ":" + window + ":" + scope + ":" + client
}

// windowPrefix is the prefix every client's counter in a window shares.
func windowPrefix(period, window string) string {
	return counterPrefix + period + ":" + window + ":"
}

// parseCounterKey splits a counter key into its parts.
func parseCounterKey(key string) (period, window, scope, client string, ok bool) {
	rest, ok := strings.CutPrefix(key, counterPrefix)
	if !ok {
		return "", "", "", "", false
	}
	parts := strings.SplitN(rest, ":", 4)
	if len(parts) != 4 || parts[3] == "" {
		return "", "", "", "", false
	}
	return parts[0], parts[1], parts[2], parts[3], true
}

// expiry is when a counter for w is dropped: after its window ends, the
// grace period, and quotas.retention.
func expiry(w Window, retention time.Duration) time.Time {
	return w.End.Add(expiryGrace + retention)
}
