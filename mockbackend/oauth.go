package main

// A minimal OAuth2 token issuer and RFC 7662 introspection endpoint, for
// trying out Gatekeeper's introspection auth mode. It's a test fixture:
// tokens live in memory, and anyone who can reach /_oauth/tokens can
// mint one.
//
//	POST /_oauth/tokens     issue a token; JSON body, every field optional:
//	                        {"sub": "alice", "client_id": "demo-app", "username": "alice",
//	                         "scope": "orders:read orders:write", "aud": "gatekeeper",
//	                         "iss": "http://mock-backend:9000", "tier": "premium",
//	                         "expires_in": 3600, "active": true}
//	POST /_oauth/revoke     revoke one: {"token": "..."}
//	POST /oauth/introspect  RFC 7662: form field token, HTTP Basic client
//	                        authentication with INTROSPECTION_CLIENT_ID and
//	                        INTROSPECTION_CLIENT_SECRET
//
// The introspection endpoint follows /_admin/fail and /_admin/slow like
// every other path, so an authorization server outage can be simulated.

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"
)

// mockToken is what was issued.
type mockToken struct {
	Sub      string `json:"sub"`
	ClientID string `json:"client_id"`
	Username string `json:"username"`
	Scope    string `json:"scope"`
	Aud      string `json:"aud"`
	Iss      string `json:"iss"`
	Tier     string `json:"tier"`
	// ExpiresIn is in seconds; 0 means 3600. A negative value issues a
	// token that has already expired.
	ExpiresIn int   `json:"expires_in"`
	Active    *bool `json:"active"`

	expires time.Time
	issued  time.Time
	revoked bool
}

var tokens = struct {
	sync.Mutex
	m map[string]*mockToken
}{m: map[string]*mockToken{}}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

var (
	introspectionClientID     = envOr("INTROSPECTION_CLIENT_ID", "gatekeeper")
	introspectionClientSecret = envOr("INTROSPECTION_CLIENT_SECRET", "gatekeeper-demo-secret")
)

func handleIssueToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	t := &mockToken{}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(t); err != nil {
			http.Error(w, "body must be a JSON object", http.StatusBadRequest)
			return
		}
	}
	if t.Sub == "" && t.ClientID == "" && t.Username == "" {
		t.Sub = "demo-user"
	}
	if t.ExpiresIn == 0 {
		t.ExpiresIn = 3600
	}
	t.issued = time.Now()
	t.expires = t.issued.Add(time.Duration(t.ExpiresIn) * time.Second)

	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	token := "mock_" + hex.EncodeToString(raw)
	tokens.Lock()
	tokens.m[token] = t
	tokens.Unlock()
	log.Printf("mock-backend %s: issued a token for sub=%q client_id=%q scope=%q expires_in=%ds", instance, t.Sub, t.ClientID, t.Scope, t.ExpiresIn)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": token, "token_type": "Bearer", "expires_in": t.ExpiresIn, "scope": t.Scope,
	})
}

func handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
		http.Error(w, `body must be {"token": "..."}`, http.StatusBadRequest)
		return
	}
	tokens.Lock()
	t, ok := tokens.m[body.Token]
	if ok {
		t.revoked = true
	}
	tokens.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleIntrospect answers RFC 7662 introspection requests.
func handleIntrospect(w http.ResponseWriter, r *http.Request) {
	if misbehave(w) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	id, secret, ok := r.BasicAuth()
	// RFC 6749 2.3.1: the client form-encodes both before Basic encoding.
	id, _ = url.QueryUnescape(id)
	secret, _ = url.QueryUnescape(secret)
	if !ok || subtle.ConstantTimeCompare([]byte(id), []byte(introspectionClientID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(secret), []byte(introspectionClientSecret)) != 1 {
		w.Header().Set("WWW-Authenticate", `Basic realm="mock-introspection"`)
		http.Error(w, "invalid client credentials", http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	tokens.Lock()
	t, found := tokens.m[r.PostForm.Get("token")]
	var resp map[string]any
	if found && !t.revoked && (t.Active == nil || *t.Active) && time.Now().Before(t.expires) {
		resp = map[string]any{
			"active": true, "token_type": "Bearer", "scope": t.Scope,
			"exp": t.expires.Unix(), "iat": t.issued.Unix(),
		}
		for k, v := range map[string]string{"sub": t.Sub, "client_id": t.ClientID, "username": t.Username, "aud": t.Aud, "iss": t.Iss, "tier": t.Tier} {
			if v != "" {
				resp[k] = v
			}
		}
	} else {
		resp = map[string]any{"active": false}
	}
	tokens.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}
