package admin

import (
	"encoding/base64"
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gatekeeper/internal/config"
	"gatekeeper/internal/middleware"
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
	if wantsCSV(r) {
		writeUsageCSV(w, page, nextCursor, len(rows))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"period": period, "total": len(rows), "usage": page, "next_cursor": nextCursor,
	})
}

// wantsCSV reports whether the usage export is asked for as CSV:
// ?format=csv, or Accept: text/csv.
func wantsCSV(r *http.Request) bool {
	if f := r.URL.Query().Get("format"); f != "" {
		return f == "csv"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/csv")
}

// writeUsageCSV writes a page of the usage export as CSV, one row per
// client and group. The next page's cursor and the total row count go in
// the X-Next-Cursor and X-Total-Count headers.
func writeUsageCSV(w http.ResponseWriter, rows []quota.UsageRow, next string, total int) {
	h := w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="quota-usage.csv"`)
	h.Set("X-Total-Count", strconv.Itoa(total))
	if next != "" {
		h.Set("X-Next-Cursor", next)
	}
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"client", "group", "period", "window_start", "window_end", "used"})
	for _, row := range rows {
		_ = cw.Write([]string{
			csvSafe(row.Client), csvSafe(row.Group), row.Period,
			row.WindowStart.Format(time.RFC3339), row.WindowEnd.Format(time.RFC3339),
			strconv.FormatInt(row.Used, 10),
		})
	}
	cw.Flush()
}

// csvSafe keeps a value a spreadsheet would run as a formula (a client
// id is partly chosen by the client: a JWT subject) from being one.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func validPeriod(p string) bool {
	for _, name := range config.QuotaPeriods {
		if p == name {
			return true
		}
	}
	return false
}

// quotaClient resolves the {client} path segment of the quota endpoints.
// A client is named the way the usage export names it: "key:<12 hex>"
// for an API key (never the key itself), "jwt:<id>", "mtls:<id>",
// "introspection:<id>", or an IP address. Its tier is ?tier=, or else
// what rate_limit.clients says for it, or "default".
func (s *Server) quotaClient(w http.ResponseWriter, r *http.Request) (quota.Client, bool) {
	cfg := s.gw.Config()
	id := r.PathValue("client")
	if !config.ValidQuotaClient(id) {
		writeError(w, http.StatusBadRequest, codeBadRequest,
			"name the client key:<12 hex chars> (an API key's fingerprint, never the key), jwt:<id>, mtls:<id>, introspection:<id>, or an IP address")
		return quota.Client{}, false
	}
	c := quota.Client{ID: id, Tier: "default"}
	if t, ok := cfg.RateLimit.Clients[id]; ok {
		c.Tier = t
	} else if strings.HasPrefix(id, "key:") {
		for k, t := range cfg.RateLimit.Clients {
			if middleware.APIKeyFingerprint(k) == id {
				c.Tier = t
			}
		}
	}
	if t := r.URL.Query().Get("tier"); t != "" {
		if _, ok := cfg.RateLimit.Tiers[t]; !ok {
			writeError(w, http.StatusBadRequest, codeBadRequest, "no rate_limit tier named "+t)
			return quota.Client{}, false
		}
		c.Tier = t
	}
	return c, true
}

// getQuota serves GET /admin/v1/quotas/{client}: the client's usage of
// every quota period and group it has, with its overrides and grants.
func (s *Server) getQuota(w http.ResponseWriter, r *http.Request) {
	e, ok := s.quotaEngine(w)
	if !ok {
		return
	}
	c, ok := s.quotaClient(w, r)
	if !ok {
		return
	}
	u, err := e.Usage(r.Context(), c)
	if err != nil {
		writeError(w, http.StatusBadGateway, codeInternal, "reading quota usage failed (is the store reachable?)")
		return
	}
	writeJSON(w, http.StatusOK, u)
}

// quotaResetRequest is the optional body of POST
// /admin/v1/quotas/{client}/reset: which group ("" for the account-wide
// quota) and period to clear. Left out, everything is cleared.
type quotaResetRequest struct {
	Group  string `json:"group"`
	Period string `json:"period"`
}

// resetQuota serves POST /admin/v1/quotas/{client}/reset: it clears the
// client's usage in the current windows, and supports ?dry_run=true.
func (s *Server) resetQuota(w http.ResponseWriter, r *http.Request) {
	e, ok := s.quotaEngine(w)
	if !ok {
		return
	}
	c, ok := s.quotaClient(w, r)
	if !ok {
		return
	}
	var req quotaResetRequest
	if !decodeBody(w, r, &req) {
		return
	}
	scope := ""
	if req.Group != "" {
		if scope, ok = e.ScopeFor(req.Group); !ok {
			writeError(w, http.StatusBadRequest, codeBadRequest, "no quota group "+req.Group)
			return
		}
	}
	if req.Period != "" && !validPeriod(req.Period) {
		writeError(w, http.StatusBadRequest, codeBadRequest, "unknown period "+req.Period)
		return
	}
	noteAuditTarget(w, "quota of "+c.ID)
	dry := dryRun(r)
	cleared := 0
	if !dry {
		n, err := e.Reset(r.Context(), c.ID, scope, req.Period)
		if err != nil {
			writeError(w, http.StatusBadGateway, codeInternal, "resetting quota usage failed (is the store reachable?)")
			return
		}
		cleared = n
	}
	u, err := e.Usage(r.Context(), c)
	if err != nil {
		writeError(w, http.StatusBadGateway, codeInternal, "reading quota usage failed (is the store reachable?)")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"action": "quota.reset", "dry_run": dry, "counters_cleared": cleared, "quota": u})
}

// quotaGrantRequest is the body of POST /admin/v1/quotas/{client}/grant:
// amount more units of period in group ("" for the account-wide quota)
// until expires_at, or for ttl ("24h") from now.
type quotaGrantRequest struct {
	Group     string    `json:"group"`
	Period    string    `json:"period"`
	Amount    int64     `json:"amount"`
	ExpiresAt time.Time `json:"expires_at"`
	TTL       string    `json:"ttl"`
}

// grantQuota serves POST /admin/v1/quotas/{client}/grant: temporary
// extra quota, which expires on its own.
func (s *Server) grantQuota(w http.ResponseWriter, r *http.Request) {
	e, ok := s.quotaEngine(w)
	if !ok {
		return
	}
	c, ok := s.quotaClient(w, r)
	if !ok {
		return
	}
	var req quotaGrantRequest
	if !decodeBody(w, r, &req) {
		return
	}
	scope, ok := e.ScopeFor(req.Group)
	if !ok {
		writeError(w, http.StatusBadRequest, codeBadRequest, "no quota group "+req.Group)
		return
	}
	expires := req.ExpiresAt
	switch {
	case req.TTL != "" && !expires.IsZero():
		writeError(w, http.StatusBadRequest, codeBadRequest, "set expires_at or ttl, not both")
		return
	case req.TTL != "":
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d <= 0 {
			writeError(w, http.StatusBadRequest, codeBadRequest, "ttl must be a positive duration, e.g. 24h")
			return
		}
		expires = time.Now().Add(d)
	case expires.IsZero():
		writeError(w, http.StatusBadRequest, codeBadRequest, "a grant needs expires_at or ttl")
		return
	}
	noteAuditTarget(w, "quota grant of "+strconv.FormatInt(req.Amount, 10)+" "+req.Period+" to "+c.ID)
	g, err := e.AddGrant(r.Context(), c.ID, scope, req.Period, req.Amount, expires)
	if err != nil {
		writeError(w, http.StatusBadRequest, codeBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"action": "quota.grant", "grant": g})
}

// quotaOverrideRequest is the body of PUT
// /admin/v1/quotas/{client}/override: the client's own limits in group
// ("" for the account-wide quota). Empty limits remove the override.
type quotaOverrideRequest struct {
	Group  string             `json:"group"`
	Limits config.QuotaLimits `json:"limits"`
}

// overrideQuota serves PUT /admin/v1/quotas/{client}/override.
func (s *Server) overrideQuota(w http.ResponseWriter, r *http.Request) {
	e, ok := s.quotaEngine(w)
	if !ok {
		return
	}
	c, ok := s.quotaClient(w, r)
	if !ok {
		return
	}
	var req quotaOverrideRequest
	if !decodeBody(w, r, &req) {
		return
	}
	scope, ok := e.ScopeFor(req.Group)
	if !ok {
		writeError(w, http.StatusBadRequest, codeBadRequest, "no quota group "+req.Group)
		return
	}
	noteAuditTarget(w, "quota override of "+c.ID)
	if err := e.SetOverride(r.Context(), c.ID, scope, req.Limits); err != nil {
		writeError(w, http.StatusBadRequest, codeBadRequest, err.Error())
		return
	}
	u, err := e.Usage(r.Context(), c)
	if err != nil {
		writeError(w, http.StatusBadGateway, codeInternal, "reading quota usage failed (is the store reachable?)")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"action": "quota.override", "quota": u})
}
