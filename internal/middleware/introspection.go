package middleware

import (
	"net/http"
	"strings"
)

// Responses to requests on introspection routes that don't get through.
// Like the JWT challenge, none of them says why a token was refused
// (inactive, expired, wrong audience...): the client learns 401, 403,
// 429, or 503 and nothing more.

// writeInsufficientScope answers 403 with an RFC 6750 insufficient_scope
// challenge naming the scopes the route requires (from the config, not
// the token).
func writeInsufficientScope(w http.ResponseWriter, required []string) {
	challenge := `Bearer realm="gatekeeper", error="insufficient_scope"`
	if len(required) > 0 {
		challenge += `, scope="` + strings.Join(required, " ") + `"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	http.Error(w, "forbidden", http.StatusForbidden)
}

// writeAuthUnavailable answers 503 when the introspection endpoint can't
// say whether the token is valid (and on_error doesn't allow a cached
// answer): the request is refused, never let through unchecked.
func writeAuthUnavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	http.Error(w, "authentication temporarily unavailable", http.StatusServiceUnavailable)
}

// writeTooManyAuthAttempts answers 429 when the client's address has
// caused too many introspection calls lately.
func writeTooManyAuthAttempts(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, "too many authentication attempts", http.StatusTooManyRequests)
}
