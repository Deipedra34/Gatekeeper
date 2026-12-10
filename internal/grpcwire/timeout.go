package grpcwire

import (
	"errors"
	"strconv"
	"time"
)

// maxTimeoutDigits is the most digits a grpc-timeout value may have.
const maxTimeoutDigits = 8

var errBadTimeout = errors.New("grpcwire: malformed grpc-timeout")

// ParseTimeout reads a grpc-timeout header value: up to eight digits and
// a unit, H (hours), M (minutes), S, m (milliseconds), u (microseconds),
// or n (nanoseconds). A value too large for a time.Duration is clamped
// to the largest one.
func ParseTimeout(s string) (time.Duration, error) {
	if len(s) < 2 || len(s) > maxTimeoutDigits+1 {
		return 0, errBadTimeout
	}
	var unit time.Duration
	switch s[len(s)-1] {
	case 'H':
		unit = time.Hour
	case 'M':
		unit = time.Minute
	case 'S':
		unit = time.Second
	case 'm':
		unit = time.Millisecond
	case 'u':
		unit = time.Microsecond
	case 'n':
		unit = time.Nanosecond
	default:
		return 0, errBadTimeout
	}
	digits := s[:len(s)-1]
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, errBadTimeout
		}
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return 0, errBadTimeout
	}
	if n > int64(maxDuration/unit) {
		return maxDuration, nil
	}
	return time.Duration(n) * unit, nil
}

const maxDuration = time.Duration(1<<63 - 1)

// FormatTimeout renders d as a grpc-timeout value, in the finest unit
// that fits in eight digits, rounding up so a deadline is never sent
// earlier than it is. A d <= 0 renders as "1n": the deadline has passed.
func FormatTimeout(d time.Duration) string {
	if d <= 0 {
		return "1n"
	}
	const limit = 1e8 // eight digits
	units := []struct {
		d time.Duration
		c byte
	}{
		{time.Nanosecond, 'n'}, {time.Microsecond, 'u'}, {time.Millisecond, 'm'},
		{time.Second, 'S'}, {time.Minute, 'M'}, {time.Hour, 'H'},
	}
	for _, u := range units {
		n := d / u.d
		if d%u.d != 0 {
			n++ // rounded up, without overflowing near the largest d
		}
		if n < limit {
			return strconv.FormatInt(int64(n), 10) + string(u.c)
		}
	}
	return strconv.Itoa(limit-1) + "H"
}
