package admin

import (
	"net/http"
	"strconv"

	"gatekeeper/internal/mirror"
)

// maxDiffsLimit caps ?limit on GET /admin/v1/mirror/{route}/diffs; the
// buffer itself holds at most compare.diff_buffer_size entries anyway.
const maxDiffsLimit = 1000

// mirrorDiffs is the body of GET /admin/v1/mirror/{route}/diffs.
type mirrorDiffs struct {
	Route        string        `json:"route"`
	ID           string        `json:"id"`
	AutoDisabled bool          `json:"auto_disabled"`
	Compare      mirrorCompare `json:"compare"`
	// Diffs are the most recent mismatches, newest first, redacted: no
	// bodies (only their size and a short hash), no query strings, and no
	// values of headers that carry credentials.
	Diffs []mirror.Diff `json:"diffs"`
}

type mirrorCompare struct {
	Enabled    bool   `json:"enabled"`
	Matches    uint64 `json:"matches"`
	Mismatches uint64 `json:"mismatches"`
	Skipped    uint64 `json:"skipped"`
	// Recorded is how many mismatches were ever recorded, older ones
	// since overwritten included; BufferSize how many are kept.
	Recorded   uint64 `json:"recorded"`
	BufferSize int    `json:"buffer_size"`
}

// getMirrorDiffs serves GET /admin/v1/mirror/{route}/diffs: a mirroring
// route's compare counts and its most recent mismatches. ?limit=N
// returns only the N newest.
func (s *Server) getMirrorDiffs(w http.ResponseWriter, r *http.Request) {
	limit := maxDiffsLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxDiffsLimit {
			writeError(w, http.StatusBadRequest, codeBadRequest, "limit must be a number between 1 and "+strconv.Itoa(maxDiffsLimit))
			return
		}
		limit = n
	}
	name := r.PathValue("route")
	for _, rt := range s.gw.Config().Routes {
		l := rt.Label()
		if l != name && l != "/"+name && routeID(l) != name {
			continue
		}
		st, ok := s.gw.MirrorRoute(l)
		if !ok {
			writeError(w, http.StatusConflict, codeConflict, "route "+l+" does not mirror requests")
			return
		}
		out := mirrorDiffs{Route: l, ID: routeID(l), AutoDisabled: st.Guard().Paused(), Diffs: []mirror.Diff{}}
		out.Compare.Matches, out.Compare.Mismatches, out.Compare.Skipped = st.CompareCounts()
		if ring := st.Diffs(); ring != nil {
			out.Compare.Enabled = true
			out.Compare.Recorded, out.Compare.BufferSize = ring.Total(), ring.Size()
			diffs := ring.Snapshot()
			if len(diffs) > limit {
				diffs = diffs[:limit]
			}
			out.Diffs = diffs
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	writeError(w, http.StatusNotFound, codeNotFound, "no route "+name+"; use a route's id from GET /admin/v1/routes, or its path prefix with the slashes escaped (%2Fapi)")
}
