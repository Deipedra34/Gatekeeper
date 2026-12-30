package apikeys

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"gatekeeper/internal/config"
)

// ErrInvalid wraps every complaint about what a caller asked for.
var ErrInvalid = errors.New("invalid key")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Spec is what a new key is made from.
type Spec struct {
	Name         string     `json:"name"`
	Description  string     `json:"description"`
	Owner        string     `json:"owner"`
	Tier         string     `json:"tier"` // "" means default
	Scopes       Scopes     `json:"scopes"`
	AllowedCIDRs []string   `json:"allowed_cidrs"`
	ExpiresAt    *time.Time `json:"expires_at"`
}

// UseConfig tells s which tiers and routes exist, for checking what new
// and changed keys refer to. Call it whenever the live config changes.
func (s *Service) UseConfig(cfg *config.Config) { s.live.Store(cfg) }

// Create makes a new key and returns its record and the full key. That's
// the only time the full key exists outside its holder's hands.
func (s *Service) Create(ctx context.Context, spec Spec, by string) (*Key, string, error) {
	now := s.now().UTC()
	full, id, secret, err := Generate(s.cfg.Prefix)
	if err != nil {
		return nil, "", err
	}
	k := &Key{
		ID: id, Name: spec.Name, Description: spec.Description, Owner: spec.Owner, Tier: spec.Tier,
		Scopes: spec.Scopes, AllowedCIDRs: spec.AllowedCIDRs, ExpiresAt: spec.ExpiresAt,
		CreatedAt: now, CreatedBy: by, Status: StatusActive, Prefix: s.cfg.Prefix, Hash: s.hasher.Hash(id, secret),
	}
	if err := normalize(k, s.live.Load()); err != nil {
		return nil, "", err
	}
	if err := checkExpiry(k.ExpiresAt, now); err != nil {
		return nil, "", err
	}
	s.ownerMu.Lock()
	defer s.ownerMu.Unlock()
	if err := s.checkOwnerLimit(ctx, k.Owner, now); err != nil {
		return nil, "", err
	}
	if err := s.store.Create(ctx, k); err != nil {
		return nil, "", err
	}
	s.verifier.Purge()
	return k, full, nil
}

// Get returns key id's record.
func (s *Service) Get(ctx context.Context, id string) (*Key, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	return s.store.Get(ctx, id)
}

// ownerPattern keeps owners safe to use in metric labels, counters, and
// admin API paths.
var ownerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// scopeMethods are the methods a scope can name.
var scopeMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"}

// normalize puts k's settings in the form they're stored in, and checks
// them against cfg.
func normalize(k *Key, cfg *config.Config) error {
	k.Name = strings.TrimSpace(k.Name)
	if k.Name == "" || len(k.Name) > 100 {
		return invalid("name is required, at most 100 characters")
	}
	if len(k.Description) > 500 {
		return invalid("description can't be longer than 500 characters")
	}
	if LooksManaged(k.Name) || LooksManaged(k.Description) {
		return invalid("name and description must not hold a key")
	}
	if !ownerPattern.MatchString(k.Owner) {
		return invalid("owner is required: letters, digits, and . _ @ - (starting with a letter or digit), at most 64 characters")
	}
	if k.Tier == "" {
		k.Tier = "default"
	}
	if _, ok := cfg.RateLimit.Tiers[k.Tier]; !ok {
		return invalid("no tier %q in rate_limit.tiers", k.Tier)
	}
	for i, m := range k.Scopes.Methods {
		m = strings.ToUpper(m)
		if !slices.Contains(scopeMethods, m) {
			return invalid("scopes.methods: %q is not an HTTP method", m)
		}
		k.Scopes.Methods[i] = m
	}
	for _, r := range k.Scopes.Routes {
		if !slices.ContainsFunc(cfg.Routes, func(rt config.Route) bool { return rt.Label() == r }) {
			return invalid("scopes.routes: no route %q", r)
		}
	}
	for _, g := range k.Scopes.Groups {
		if _, ok := cfg.APIKeys.Managed.RouteGroups[g]; !ok {
			return invalid("scopes.groups: no group %q in api_keys.managed.route_groups", g)
		}
	}
	for i, c := range k.AllowedCIDRs {
		p, err := parseCIDR(c)
		if err != nil {
			return invalid("allowed_cidrs: %q is not an IP address or CIDR range", c)
		}
		k.AllowedCIDRs[i] = p.String()
	}
	return nil
}

// parseCIDR parses a range, or a single address as a range of one.
func parseCIDR(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap().WithZone("")
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	return p.Masked(), err
}

func checkExpiry(at *time.Time, now time.Time) error {
	if at != nil && !at.After(now) {
		return invalid("expires_at must be in the future")
	}
	return nil
}

// ErrOwnerLimit says an owner has max_keys_per_owner keys already.
var ErrOwnerLimit = errors.New("this owner already has api_keys.managed.max_keys_per_owner keys; revoke one first")

// checkOwnerLimit fails when owner can't have another key. Revoked and
// expired keys don't count; disabled ones do, since they can come back.
// Callers hold ownerMu, which makes the limit exact on one instance; two
// instances creating keys for one owner at the same moment can go over it
// by one.
func (s *Service) checkOwnerLimit(ctx context.Context, owner string, now time.Time) error {
	if s.cfg.MaxKeysPerOwner == 0 {
		return nil
	}
	keys, err := s.store.List(ctx)
	if err != nil {
		return err
	}
	n := 0
	for _, k := range keys {
		if st := k.EffectiveStatus(now); k.Owner == owner && (st == StatusActive || st == StatusDisabled) {
			n++
		}
	}
	if n >= s.cfg.MaxKeysPerOwner {
		return ErrOwnerLimit
	}
	return nil
}

// ErrRevoked is the answer to changing a revoked key: revoking is for
// good.
var ErrRevoked = errors.New("this key is revoked, which is permanent; create a new one")

// change applies fn to key id, unless it's revoked, and drops cached
// records so it takes effect here at once.
func (s *Service) change(ctx context.Context, id string, fn func(*Key) error) (*Key, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	// Even after an error: the change may have gone through before it.
	defer s.verifier.Purge()
	return s.store.Update(ctx, id, func(k *Key) error {
		if k.Status == StatusRevoked {
			return ErrRevoked
		}
		return fn(k)
	})
}

// Disable stops key id working until Enable.
func (s *Service) Disable(ctx context.Context, id string) (*Key, error) {
	return s.change(ctx, id, func(k *Key) error { k.Status = StatusDisabled; return nil })
}

// Enable makes a disabled key work again.
func (s *Service) Enable(ctx context.Context, id string) (*Key, error) {
	return s.change(ctx, id, func(k *Key) error { k.Status = StatusActive; return nil })
}

// Revoke stops key id working for good, both its secret and one still in
// its rotation grace period. The hashes stay, so a late use is counted as
// revoked rather than unknown. Revoking a revoked key changes nothing.
func (s *Service) Revoke(ctx context.Context, id string) (*Key, error) {
	k, err := s.change(ctx, id, func(k *Key) error { k.Status = StatusRevoked; return nil })
	if errors.Is(err, ErrRevoked) {
		return s.store.Get(ctx, id)
	}
	return k, err
}
