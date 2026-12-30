package admin

import (
	"errors"
	"net/http"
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
