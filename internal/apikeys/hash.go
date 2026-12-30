package apikeys

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"

	"gatekeeper/internal/config"
)

// A secret is stored as HMAC-SHA256(pepper, id ":" secret): a hash keyed
// with a server-side pepper that never sits next to the hashes, so a
// leaked store alone can't be checked against guesses. A slow hash such
// as argon2id would add nothing here: secrets are 256 random bits, not
// passwords, so there's nothing to guess, and it would cost every
// uncached request milliseconds of CPU. Hashing the id in binds a hash
// to its key: one copied onto another record doesn't verify.

// minPepperBytes is the shortest pepper accepted.
const minPepperBytes = 32

// Hasher hashes and checks key secrets with a pepper.
type Hasher struct {
	pepper []byte
}

// NewHasher returns a Hasher with pepper.
func NewHasher(pepper []byte) (*Hasher, error) {
	if len(pepper) < minPepperBytes {
		return nil, fmt.Errorf("apikeys: the pepper must be at least %d bytes", minPepperBytes)
	}
	return &Hasher{pepper: append([]byte(nil), pepper...)}, nil
}

// LoadPepper reads the pepper m names: from the environment variable
// pepper_env, or the file pepper_file (surrounding whitespace trimmed).
// Errors never include the pepper.
func LoadPepper(m *config.ManagedKeysConfig) ([]byte, error) {
	var p string
	switch {
	case m.PepperEnv != "":
		p = os.Getenv(m.PepperEnv)
		if p == "" {
			return nil, fmt.Errorf("apikeys: environment variable %s named by pepper_env is empty or unset", m.PepperEnv)
		}
	case m.PepperFile != "":
		raw, err := os.ReadFile(m.PepperFile)
		if err != nil {
			return nil, fmt.Errorf("apikeys: reading pepper_file: %w", err)
		}
		p = strings.TrimSpace(string(raw))
	default:
		return nil, errors.New("apikeys: no pepper configured")
	}
	if len(p) < minPepperBytes {
		return nil, fmt.Errorf("apikeys: the pepper must be at least %d bytes", minPepperBytes)
	}
	return []byte(p), nil
}

// Hash returns the stored form of key id's secret.
func (h *Hasher) Hash(id, secret string) []byte {
	mac := hmac.New(sha256.New, h.pepper)
	mac.Write([]byte(id))
	mac.Write([]byte{':'})
	mac.Write([]byte(secret))
	return mac.Sum(nil)
}

// Verify reports whether secret hashes to stored, in constant time.
func (h *Hasher) Verify(id, secret string, stored []byte) bool {
	return hmac.Equal(h.Hash(id, secret), stored)
}
