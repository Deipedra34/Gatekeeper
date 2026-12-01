package introspection

import (
	"crypto/sha256"
	"encoding/hex"
)

// keyPrefix starts every introspection cache key in the shared store,
// keeping them apart from rate limiter and response cache keys.
const keyPrefix = "introspection:"

// namespace identifies an endpoint and client ID in cache keys, so a
// reload that points at another authorization server (or authenticates
// as another client) never reads what the old one said.
func namespace(endpoint, clientID string) string {
	sum := sha256.Sum256([]byte(endpoint + "\x00" + clientID))
	return hex.EncodeToString(sum[:])[:12]
}

// tokenHash is the token's SHA-256, hex encoded: what a token is known
// by in the cache, the singleflight group, and anywhere else it has to
// be identified. The raw token is never stored or used as a key.
func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// cacheKey is the store key of the cached result for the token whose
// hash is hash.
func cacheKey(ns, hash string) string {
	return keyPrefix + ns + ":" + hash
}
