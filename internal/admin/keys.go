package admin

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"gatekeeper/internal/apikeys"
)

// keyService returns managed keys, answering 404 when they're off.
func (s *Server) keyService(w http.ResponseWriter) (*apikeys.Service, bool) {
	ks := s.gw.Keys()
	if ks == nil {
		writeError(w, http.StatusNotFound, codeNotFound, "managed API keys are not enabled (api_keys.managed.enabled)")
		return nil, false
	}
	return ks, true
}

// writeKeyError answers a failed key operation.
func writeKeyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, apikeys.ErrInvalid):
		writeError(w, http.StatusBadRequest, codeBadRequest, err.Error())
	case errors.Is(err, apikeys.ErrNotFound):
		writeError(w, http.StatusNotFound, codeNotFound, "no managed key with that id")
	case errors.Is(err, apikeys.ErrOwnerLimit), errors.Is(err, apikeys.ErrRevoked):
		writeError(w, http.StatusConflict, codeConflict, err.Error())
	default:
		writeError(w, http.StatusBadGateway, codeInternal, "the key store failed (is it reachable?): "+err.Error())
	}
}

// createdKey is the answer to creating or rotating a key: the only two
// that ever hold a full key.
type createdKey struct {
	Key string `json:"key"`
	apikeys.PublicKey
	Notice string `json:"notice"`
}

const keyNotice = "Store this key now: it is not kept and can't be shown again."

// createKey serves POST /admin/v1/keys.
func (s *Server) createKey(w http.ResponseWriter, r *http.Request) {
	ks, ok := s.keyService(w)
	if !ok {
		return
	}
	var spec apikeys.Spec
	if !decodeBody(w, r, &spec) {
		return
	}
	k, full, err := ks.Create(r.Context(), spec, adminIdentity(w))
	if err != nil {
		writeKeyError(w, err)
		return
	}
	noteAuditTarget(w, "key "+k.ID)
	w.Header().Set("Location", "/admin/v1/keys/"+k.ID)
	writeJSON(w, http.StatusCreated, createdKey{Key: full, PublicKey: k.Public(time.Now()), Notice: keyNotice})
}

// adminIdentity is who's making the request w answers, as the audit log
// names them.
func adminIdentity(w http.ResponseWriter) string {
	if rec, ok := w.(*statusRecorder); ok {
		return rec.identity
	}
	return ""
}

const (
	defaultKeyPage = 100
	maxKeyPage     = 1000
)

// listKeys serves GET /admin/v1/keys: a page of keys in id order (limit,
// default 100, at most 1000; cursor, the previous page's next_cursor),
// filtered by owner, tier, and status.
func (s *Server) listKeys(w http.ResponseWriter, r *http.Request) {
	ks, ok := s.keyService(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := apikeys.Filter{Owner: q.Get("owner"), Tier: q.Get("tier"), Status: q.Get("status"), After: q.Get("cursor"), Limit: defaultKeyPage}
	switch f.Status {
	case "", apikeys.StatusActive, apikeys.StatusDisabled, apikeys.StatusRevoked, apikeys.StatusExpired:
	default:
		writeError(w, http.StatusBadRequest, codeBadRequest, "status must be active, disabled, revoked, or expired")
		return
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n > maxKeyPage {
			writeError(w, http.StatusBadRequest, codeBadRequest, "limit must be between 1 and "+strconv.Itoa(maxKeyPage))
			return
		}
		f.Limit = n
	}
	if f.After != "" && !apikeys.ValidID(f.After) {
		writeError(w, http.StatusBadRequest, codeBadRequest, "cursor is not one this endpoint returned")
		return
	}
	p, err := ks.List(r.Context(), f)
	if err != nil {
		writeKeyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": p.Keys, "total": p.Total, "next_cursor": p.Next})
}

// keyAction runs op on the key the path names and answers with the key
// as it is afterwards.
func (s *Server) keyAction(op func(*apikeys.Service, context.Context, string) (*apikeys.Key, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ks, ok := s.keyService(w)
		if !ok {
			return
		}
		k, err := op(ks, r.Context(), r.PathValue("id"))
		if err != nil {
			writeKeyError(w, err)
			return
		}
		noteAuditTarget(w, "key "+k.ID)
		writeJSON(w, http.StatusOK, k.Public(time.Now()))
	}
}

// updateKey serves PATCH /admin/v1/keys/{id}.
func (s *Server) updateKey(w http.ResponseWriter, r *http.Request) {
	var p apikeys.Patch
	if !decodeBody(w, r, &p) {
		return
	}
	s.keyAction(func(ks *apikeys.Service, ctx context.Context, id string) (*apikeys.Key, error) {
		return ks.Update(ctx, id, p)
	})(w, r)
}

// rotateKey serves POST /admin/v1/keys/{id}/rotate. The optional body
// {"grace_period": "1h"} overrides rotation_grace; "0s" ends the old
// secret at once.
func (s *Server) rotateKey(w http.ResponseWriter, r *http.Request) {
	ks, ok := s.keyService(w)
	if !ok {
		return
	}
	var req struct {
		GracePeriod *string `json:"grace_period"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	var grace *time.Duration
	if req.GracePeriod != nil {
		d, err := time.ParseDuration(*req.GracePeriod)
		if err != nil {
			writeError(w, http.StatusBadRequest, codeBadRequest, "grace_period must be a duration such as 1h30m")
			return
		}
		grace = &d
	}
	k, full, err := ks.Rotate(r.Context(), r.PathValue("id"), grace)
	if err != nil {
		writeKeyError(w, err)
		return
	}
	noteAuditTarget(w, "key "+k.ID)
	writeJSON(w, http.StatusOK, createdKey{Key: full, PublicKey: k.Public(time.Now()), Notice: keyNotice})
}
