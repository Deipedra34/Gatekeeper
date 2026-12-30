// Package apikeys implements managed API keys: keys created, rotated, and
// revoked at runtime, stored as peppered hashes in the gateway's store or
// a file, and verified on the request path from a short-lived cache.
package apikeys

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

// A managed key is
//
//	<prefix>_<id>_<secret>
//
// e.g. gk_live_3f9c1b7e5a2d_<52 base32 characters>. The prefix says what
// it is (and lets secret scanners find leaked ones); the id, 12 hex
// characters, is public: logs, metrics, traces, and the admin API name a
// key by it. The secret, 32 random bytes, is shown once, when the key is
// created, and only its hash is stored.
const (
	idBytes     = 6
	secretBytes = 32
	// IDLength and SecretLength are the lengths of the encoded parts.
	IDLength     = idBytes * 2
	SecretLength = 52
)

var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// keyPattern matches any managed key, whatever its prefix.
var keyPattern = regexp.MustCompile(`^([a-z0-9]+(?:_[a-z0-9]+)*)_([0-9a-f]{12})_([a-z2-7]{52})$`)

// Generate makes a new key with prefix from crypto/rand: the full key,
// its id, and its secret.
func Generate(prefix string) (full, id, secret string, err error) {
	raw := make([]byte, idBytes+secretBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", "", "", err
	}
	id = hex.EncodeToString(raw[:idBytes])
	secret = strings.ToLower(secretEncoding.EncodeToString(raw[idBytes:]))
	return prefix + "_" + id + "_" + secret, id, secret, nil
}

// maxKeyLength bounds what's hashed for a key that isn't in the managed
// format.
const maxKeyLength = 512

// split takes any presented key apart. One in the managed format has its
// id in it. Any other can only be a key imported from the config file:
// its id is the first 12 hex characters of its SHA-256, the same as its
// fingerprint in metrics and logs, and the whole of it is the secret.
func split(key string) (prefix, id, secret string, err error) {
	if prefix, id, secret, err = Parse(key); err == nil {
		return prefix, id, secret, nil
	}
	if key == "" || len(key) > maxKeyLength {
		return "", "", "", ErrMalformed
	}
	sum := sha256.Sum256([]byte(key))
	return "", hex.EncodeToString(sum[:idBytes]), key, nil
}

// ErrMalformed is Parse's error for a value that isn't a managed key.
var ErrMalformed = errors.New("apikeys: not a managed key")

// Parse splits a managed key into its prefix, id, and secret.
func Parse(key string) (prefix, id, secret string, err error) {
	m := keyPattern.FindStringSubmatch(key)
	if m == nil {
		return "", "", "", ErrMalformed
	}
	return m[1], m[2], m[3], nil
}

// LooksManaged reports whether v has the shape of a managed key, with
// any prefix. Mirroring uses it to strip managed secrets wherever they
// appear.
func LooksManaged(v string) bool { return keyPattern.MatchString(v) }

// ValidID reports whether id is a key id.
func ValidID(id string) bool {
	if len(id) != IDLength {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && strings.ToLower(id) == id
}
