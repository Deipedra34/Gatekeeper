package apikeys

import (
	"context"
	"encoding/json"
	"time"
)

// Patch changes a key's settings; fields left out stay as they are. The
// owner can't change: counters and quotas are kept by it.
type Patch struct {
	Name         *string      `json:"name"`
	Description  *string      `json:"description"`
	Tier         *string      `json:"tier"`
	Scopes       *Scopes      `json:"scopes"`        // replaced whole
	AllowedCIDRs *[]string    `json:"allowed_cidrs"` // replaced whole
	ExpiresAt    OptionalTime `json:"expires_at"`    // null removes it
}

// OptionalTime tells a field that was left out from one set to null.
type OptionalTime struct {
	Set  bool
	Time *time.Time
}

// UnmarshalJSON implements json.Unmarshaler.
func (o *OptionalTime) UnmarshalJSON(raw []byte) error {
	o.Set = true
	return json.Unmarshal(raw, &o.Time)
}

// Update applies p to key id.
func (s *Service) Update(ctx context.Context, id string, p Patch) (*Key, error) {
	now := s.now()
	if err := checkExpiry(p.ExpiresAt.Time, now); err != nil {
		return nil, err
	}
	s.ownerMu.Lock()
	defer s.ownerMu.Unlock()
	if p.ExpiresAt.Set {
		// A key extended after it expired counts for its owner again.
		k, err := s.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		if k.EffectiveStatus(now) == StatusExpired {
			if err := s.checkOwnerLimit(ctx, k.Owner, now); err != nil {
				return nil, err
			}
		}
	}
	return s.change(ctx, id, func(k *Key) error {
		if p.Name != nil {
			k.Name = *p.Name
		}
		if p.Description != nil {
			k.Description = *p.Description
		}
		if p.Tier != nil {
			k.Tier = *p.Tier
		}
		if p.Scopes != nil {
			k.Scopes = *p.Scopes
		}
		if p.AllowedCIDRs != nil {
			k.AllowedCIDRs = *p.AllowedCIDRs
		}
		if p.ExpiresAt.Set {
			k.ExpiresAt = p.ExpiresAt.Time
		}
		return s.normalizeChanged(k, p)
	})
}

// normalizeChanged checks the settings p changed. The others were fine
// when they were set: a route since removed from the config mustn't keep
// a key from being renamed.
func (s *Service) normalizeChanged(k *Key, p Patch) error {
	c := k.Clone()
	if p.Tier == nil {
		c.Tier = "default"
	}
	if p.Scopes == nil {
		c.Scopes = Scopes{}
	}
	if err := normalize(c, s.live.Load()); err != nil {
		return err
	}
	k.Name, k.AllowedCIDRs = c.Name, c.AllowedCIDRs
	if p.Tier != nil {
		k.Tier = c.Tier
	}
	if p.Scopes != nil {
		k.Scopes = c.Scopes
	}
	return nil
}
