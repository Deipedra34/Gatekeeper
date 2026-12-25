package quota

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// UsageRow is one client's usage of one quota period in the export.
type UsageRow struct {
	Client string `json:"client"`
	// Group is the group's name, "" for the account-wide quota.
	Group       string    `json:"group,omitempty"`
	Period      string    `json:"period"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	Used        int64     `json:"used"`
}

// Export reports every client's usage of period in the window that
// contains at: for a calendar period that window, for a rolling one the
// period ending at at. Rows are sorted by client, then group. Windows
// before the current one are only there while quotas.retention keeps
// them. It scans the store's keys, so it's for reports, not the request
// path.
func (e *Engine) Export(ctx context.Context, period string, at time.Time) ([]UsageRow, error) {
	p, ok := e.policy.periods[period]
	if !ok {
		return nil, fmt.Errorf("quota: unknown period %q", period)
	}
	windows := p.Windows(at)
	inWindow := map[string]bool{}
	for _, w := range windows {
		inWindow[w.ID] = true
	}
	prefix := windowPrefix(period, windows[0].ID)
	if p.Rolling() {
		// Every bucket of the period: they share no longer prefix.
		prefix = counterPrefix + period + ":"
	}
	keys, err := e.counters.ScanKeys(ctx, prefix)
	if err != nil {
		return nil, err
	}
	keys = slices.DeleteFunc(keys, func(k string) bool {
		_, window, _, _, ok := parseCounterKey(k)
		return !ok || !inWindow[window]
	})
	values, err := e.counters.LoadCounters(ctx, keys)
	if err != nil {
		return nil, err
	}

	type id struct{ client, scope string }
	used := map[id]int64{}
	for i, k := range keys {
		_, _, scope, client, _ := parseCounterKey(k)
		used[id{client, scope}] += values[i]
	}
	start, end := windows[0].Start.UTC(), windows[len(windows)-1].End.UTC()
	rows := make([]UsageRow, 0, len(used))
	for k, n := range used {
		if n == 0 {
			continue
		}
		rows = append(rows, UsageRow{
			Client: k.client, Group: groupName(k.scope), Period: period,
			WindowStart: start, WindowEnd: end, Used: n,
		})
	}
	slices.SortFunc(rows, func(a, b UsageRow) int {
		if c := strings.Compare(a.Client, b.Client); c != 0 {
			return c
		}
		return strings.Compare(a.Group, b.Group)
	})
	return rows, nil
}

// Export page sizes.
const (
	DefaultPageSize = 100
	MaxPageSize     = 1000
)

// Page returns the rows after cursor (the Cursor of the last row of the
// previous page, "" for the first page), at most size of them, and the
// cursor of the next page, "" on the last one. Rows are sorted, so a
// cursor stays valid while usage changes: a client that first uses quota
// between two pages shows up on a later page, or not at all if it sorts
// before the cursor.
func Page(rows []UsageRow, cursor string, size int) ([]UsageRow, string) {
	if size <= 0 {
		size = DefaultPageSize
	}
	size = min(size, MaxPageSize)
	start := 0
	if cursor != "" {
		start, _ = slices.BinarySearchFunc(rows, cursor, func(r UsageRow, c string) int {
			return strings.Compare(r.Cursor(), c)
		})
		if start < len(rows) && rows[start].Cursor() == cursor {
			start++
		}
	}
	end := min(start+size, len(rows))
	page := rows[start:end]
	if end < len(rows) && len(page) > 0 {
		return page, page[len(page)-1].Cursor()
	}
	return page, ""
}

// Cursor identifies r's place in the export's order.
func (r UsageRow) Cursor() string { return r.Client + "\x00" + r.Group }
