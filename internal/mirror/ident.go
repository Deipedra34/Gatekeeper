package mirror

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

// Headers every mirrored request carries, so a shadow backend can tell a
// mirrored request from a real one and skip its side effects (sending
// email, charging a card, calling third parties), and so the gateway can
// refuse to mirror a mirror.
const (
	// HeaderMirror is "true" on every mirrored request.
	HeaderMirror = "X-Gatekeeper-Mirror"
	// HeaderMirrorID is a random ID of its own for each mirrored request,
	// also recorded with its mismatch, if any.
	HeaderMirrorID = "X-Gatekeeper-Mirror-Id"
)

// NewID returns a fresh mirror request ID: 16 random bytes, in hex.
func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Mark sets the mirror headers on h.
func Mark(h http.Header, id string) {
	h.Set(HeaderMirror, "true")
	h.Set(HeaderMirrorID, id)
}

// IsMirrored reports whether r is itself a mirrored request: one that
// carries HeaderMirror. A gateway never mirrors it again, so two
// gateways shadowing each other can't loop.
func IsMirrored(r *http.Request) bool {
	return r.Header.Get(HeaderMirror) != ""
}
