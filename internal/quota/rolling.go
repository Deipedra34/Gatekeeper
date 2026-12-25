package quota

import (
	"strconv"
	"time"
)

// A rolling period counts in buckets of fixed length, aligned on the Unix
// epoch, so every instance and every time zone agrees on them. Its usage
// at t is the sum of the bucket t falls in and the buckets-1 before it:
// rolling_24h counts the current hour and the 23 before it, rolling_30d
// the current day (UTC) and the 29 before it. A request therefore stops
// counting between buckets-1 and buckets bucket lengths after it was
// made, when its bucket drops out, instead of to the second.

// bucketIndex is the number of the bucket t falls in.
func (p Period) bucketIndex(t time.Time) int64 {
	n := t.UnixNano() / int64(p.bucket)
	if t.UnixNano() < 0 && t.UnixNano()%int64(p.bucket) != 0 {
		n-- // floor, not truncation, before 1970
	}
	return n
}

// bucketStart is when bucket i starts.
func (p Period) bucketStart(i int64) time.Time {
	return time.Unix(0, i*int64(p.bucket)).UTC()
}

// rollingWindows are the buckets making up p's usage at t, oldest first.
func (p Period) rollingWindows(t time.Time) []Window {
	cur := p.bucketIndex(t)
	out := make([]Window, p.buckets)
	for k := range out {
		i := cur - int64(p.buckets-1-k)
		start := p.bucketStart(i)
		out[k] = Window{Start: start, End: start.Add(p.bucket), ID: strconv.FormatInt(start.Unix(), 10)}
	}
	return out
}

// rollingReset is when enough of the oldest buckets will have dropped out
// for usage plus cost to fit limit again; when usage already leaves room,
// it's when the oldest bucket with any usage drops out, the next time
// usage goes down. With no usage at all, or a cost larger than the limit,
// it's when the current bucket ends.
func (p Period) rollingReset(t time.Time, counts []int64, limit, cost int64) time.Time {
	cur := p.bucketIndex(t)
	// Bucket k of counts drops out when bucket cur+k+1 starts.
	dropsOut := func(k int) time.Time { return p.bucketStart(cur + int64(k) + 1) }
	var used int64
	for _, c := range counts {
		used += c
	}
	if used+cost <= limit {
		for k, c := range counts {
			if c > 0 {
				return dropsOut(k)
			}
		}
		return dropsOut(0)
	}
	if cost <= limit {
		for k, c := range counts {
			used -= c
			if used+cost <= limit {
				return dropsOut(k)
			}
		}
	}
	return dropsOut(0)
}
