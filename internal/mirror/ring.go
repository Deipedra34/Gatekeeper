package mirror

import "sync"

// DiffRing keeps a route's most recent mismatches, for
// GET /admin/v1/mirror/{route}/diffs: a fixed number of them, the oldest
// overwritten first, so memory stays bounded however many mismatch.
type DiffRing struct {
	mu    sync.Mutex
	buf   []Diff
	next  int
	full  bool
	total uint64
}

// NewDiffRing returns a ring holding the last size diffs (at least one).
func NewDiffRing(size int) *DiffRing {
	return &DiffRing{buf: make([]Diff, max(size, 1))}
}

// Add records d, overwriting the oldest diff once the ring is full.
func (r *DiffRing) Add(d Diff) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf[r.next] = d
	r.next = (r.next + 1) % len(r.buf)
	if r.next == 0 {
		r.full = true
	}
	r.total++
}

// Snapshot returns the diffs held, newest first, as a copy.
func (r *DiffRing) Snapshot() []Diff {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.next
	if r.full {
		n = len(r.buf)
	}
	out := make([]Diff, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, r.buf[(r.next-i+len(r.buf))%len(r.buf)])
	}
	return out
}

// Total returns how many diffs were ever added, overwritten ones too.
func (r *DiffRing) Total() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.total
}

// Size returns how many diffs the ring holds at most.
func (r *DiffRing) Size() int { return len(r.buf) }

// Resized returns a ring of size holding r's newest diffs, or r itself
// when it's already that size.
func (r *DiffRing) Resized(size int) *DiffRing {
	size = max(size, 1)
	if r.Size() == size {
		return r
	}
	out := NewDiffRing(size)
	diffs := r.Snapshot()
	for i := min(len(diffs), size) - 1; i >= 0; i-- {
		out.Add(diffs[i])
	}
	return out
}
