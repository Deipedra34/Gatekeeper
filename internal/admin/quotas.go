package admin

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"time"

	"gatekeeper/internal/config"
	"gatekeeper/internal/quota"
)

// quotaEngine returns the live quota engine, answering 404 when quotas
// are off.
func (s *Server) quotaEngine(w http.ResponseWriter) (*quota.Engine, bool) {
	e := s.gw.Quota()
	if e == nil {
		writeError(w, http.StatusNotFound, codeNotFound, "quotas are not enabled (quotas.enabled)")
		return nil, false
	}
	return e, true
}

// quotaUsage serves GET /admin/v1/quotas/usage?period=monthly: every
// client's usage of one period, for reports, a page at a time (limit,
// default 100, at most 1000; cursor, from the previous page's
// next_cursor). at=<RFC 3339 time> picks an earlier window, while
// quotas.retention keeps it.
func (s *Server) quotaUsage(w http.ResponseWriter, r *http.Request) {
	e, ok := s.quotaEngine(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	period := q.Get("period")
	if period == "" {
		writeError(w, http.StatusBadRequest, codeBadRequest, "period is required: hourly, daily, monthly, rolling_24h, or rolling_30d")
		return
	}
	at := time.Now()
	if v := q.Get("at"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, codeBadRequest, "at must be an RFC 3339 time, e.g. 2026-11-15T00:00:00Z")
			return
		}
		at = t
	}
	size := quota.DefaultPageSize
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n > quota.MaxPageSize {
			writeError(w, http.StatusBadRequest, codeBadRequest, "limit must be between 1 and "+strconv.Itoa(quota.MaxPageSize))
			return
		}
		size = n
	}
	cursor := ""
	if v := q.Get("cursor"); v != "" {
		raw, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, codeBadRequest, "cursor is not one this endpoint returned")
			return
		}
		cursor = string(raw)
	}

	rows, err := e.Export(r.Context(), period, at)
	if err != nil {
		if !validPeriod(period) {
			writeError(w, http.StatusBadRequest, codeBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusBadGateway, codeInternal, "reading quota usage failed (is the store reachable?): "+err.Error())
		return
	}
	page, next := quota.Page(rows, cursor, size)
	nextCursor := ""
	if next != "" {
		nextCursor = base64.RawURLEncoding.EncodeToString([]byte(next))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"period": period, "total": len(rows), "usage": page, "next_cursor": nextCursor,
	})
}

func validPeriod(p string) bool {
	for _, name := range config.QuotaPeriods {
		if p == name {
			return true
		}
	}
	return false
}
