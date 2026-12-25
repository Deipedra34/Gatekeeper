package store

import (
	"context"
	"time"
)

// Counters is implemented by stores that keep quota counters: several
// counters added to, or read, in one atomic step, so a request counted
// against an hourly, a daily, and a monthly quota is counted against all
// three or none, and concurrent requests on different gateway instances
// never lose an update.
type Counters interface {
	// AddCounters adds n to every key in keys, atomically, and returns
	// their values afterwards. A key that doesn't exist yet starts at 0
	// and expires at the matching expireAt; one that exists keeps its
	// expiry, so a counter lives exactly as long as its period.
	AddCounters(ctx context.Context, keys []string, n int64, expireAt []time.Time) ([]int64, error)

	// LoadCounters returns the values of keys, 0 for one that doesn't
	// exist or has expired.
	LoadCounters(ctx context.Context, keys []string) ([]int64, error)

	// ScanKeys returns every live key starting with prefix, in no
	// particular order. It walks the whole keyspace, so it's for admin
	// reports, never the request path.
	ScanKeys(ctx context.Context, prefix string) ([]string, error)
}
