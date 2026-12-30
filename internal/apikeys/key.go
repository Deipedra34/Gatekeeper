package apikeys

import (
	"slices"
	"time"
)

// Key statuses.
const (
	StatusActive   = "active"
	StatusDisabled = "disabled" // can be enabled again
	StatusRevoked  = "revoked"  // for good
	StatusExpired  = "expired"  // past expires_at; reported, never stored
)

// Scopes limit what a key may call. Empty, it may call anything its
// route's auth mode lets an API key call.
type Scopes struct {
	// Routes are route labels (path_prefix, or host), Groups names of
	// api_keys.managed.route_groups, and Methods HTTP methods. A request
	// must match a route or group (when any is set) and a method (when
	// any is set).
	Routes  []string `json:"routes,omitempty"`
	Groups  []string `json:"groups,omitempty"`
	Methods []string `json:"methods,omitempty"`
}

// Empty reports whether s allows everything.
func (s Scopes) Empty() bool {
	return len(s.Routes) == 0 && len(s.Groups) == 0 && len(s.Methods) == 0
}

// Key is a managed key's record. Hash and PreviousHash are the only
// traces of its secrets; neither ever leaves the package through the
// admin API (see Public).
type Key struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Owner is who the key belongs to: rate limits, quotas, and metrics
	// count by it, so an owner's keys share them.
	Owner        string     `json:"owner"`
	Tier         string     `json:"tier"`
	Scopes       Scopes     `json:"scopes"`
	AllowedCIDRs []string   `json:"allowed_cidrs,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	CreatedBy    string     `json:"created_by"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	Status       string     `json:"status"`
	// Prefix is the key's prefix, or "" for one imported from the config
	// file, which keeps the form it had until it's rotated.
	Prefix string `json:"prefix"`

	Hash []byte `json:"hash"`
	// PreviousHash is the secret a rotation replaced, and PreviousPrefix
	// the prefix it came with, valid until PreviousExpiresAt.
	PreviousHash      []byte     `json:"previous_hash,omitempty"`
	PreviousPrefix    string     `json:"previous_prefix,omitempty"`
	PreviousExpiresAt *time.Time `json:"previous_expires_at,omitempty"`
	RotatedAt         *time.Time `json:"rotated_at,omitempty"`
}

// EffectiveStatus is the key's status at now: expired once past
// expires_at, whatever was stored.
func (k *Key) EffectiveStatus(now time.Time) string {
	if k.Status == StatusActive && k.ExpiresAt != nil && !now.Before(*k.ExpiresAt) {
		return StatusExpired
	}
	return k.Status
}

// Clone returns a deep copy of k.
func (k *Key) Clone() *Key {
	c := *k
	c.Scopes.Routes = slices.Clone(k.Scopes.Routes)
	c.Scopes.Groups = slices.Clone(k.Scopes.Groups)
	c.Scopes.Methods = slices.Clone(k.Scopes.Methods)
	c.AllowedCIDRs = slices.Clone(k.AllowedCIDRs)
	c.Hash = slices.Clone(k.Hash)
	c.PreviousHash = slices.Clone(k.PreviousHash)
	return &c
}

// PublicKey is a key as the admin API shows it: everything but its
// hashes.
type PublicKey struct {
	ID                string     `json:"id"`
	Prefix            string     `json:"prefix"`
	Name              string     `json:"name"`
	Description       string     `json:"description,omitempty"`
	Owner             string     `json:"owner"`
	Tier              string     `json:"tier"`
	Scopes            Scopes     `json:"scopes"`
	AllowedCIDRs      []string   `json:"allowed_cidrs"`
	CreatedAt         time.Time  `json:"created_at"`
	CreatedBy         string     `json:"created_by"`
	LastUsedAt        *time.Time `json:"last_used_at"`
	ExpiresAt         *time.Time `json:"expires_at"`
	Status            string     `json:"status"`
	RotatedAt         *time.Time `json:"rotated_at,omitempty"`
	PreviousExpiresAt *time.Time `json:"previous_secret_expires_at,omitempty"`
}

// Public returns k without its hashes, with its status at now.
func (k *Key) Public(now time.Time) PublicKey {
	p := PublicKey{
		ID: k.ID, Prefix: k.Prefix, Name: k.Name, Description: k.Description, Owner: k.Owner, Tier: k.Tier,
		Scopes: k.Scopes, AllowedCIDRs: k.AllowedCIDRs, CreatedAt: k.CreatedAt, CreatedBy: k.CreatedBy,
		LastUsedAt: k.LastUsedAt, ExpiresAt: k.ExpiresAt, Status: k.EffectiveStatus(now), RotatedAt: k.RotatedAt,
	}
	if k.PreviousExpiresAt != nil && now.Before(*k.PreviousExpiresAt) {
		p.PreviousExpiresAt = k.PreviousExpiresAt
	}
	if p.AllowedCIDRs == nil {
		p.AllowedCIDRs = []string{}
	}
	return p
}
