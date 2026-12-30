package apikeys

import (
	"context"
	"time"
)

// MaxRotationGrace is the longest a replaced secret can keep working.
const MaxRotationGrace = 30 * 24 * time.Hour

// Rotate gives key id a new secret and returns the new full key, once.
// The old secret keeps working for grace (nil means rotation_grace; 0
// ends it now). Rotating again within the grace period ends the oldest
// secret at once: at most two work at any time.
func (s *Service) Rotate(ctx context.Context, id string, grace *time.Duration) (*Key, string, error) {
	keep := s.cfg.RotationGrace.Duration
	if grace != nil {
		keep = *grace
	}
	if keep < 0 || keep > MaxRotationGrace {
		return nil, "", invalid("the grace period must be between 0 and %s", MaxRotationGrace)
	}
	// Only the secret of the generated key is used; the id stays.
	_, _, secret, err := Generate(s.cfg.Prefix)
	if err != nil {
		return nil, "", err
	}
	now := s.now().UTC()
	k, err := s.change(ctx, id, func(k *Key) error {
		k.PreviousHash, k.PreviousPrefix, k.PreviousExpiresAt = nil, "", nil
		if keep > 0 {
			until := now.Add(keep)
			k.PreviousHash, k.PreviousPrefix, k.PreviousExpiresAt = k.Hash, k.Prefix, &until
		}
		k.Hash, k.Prefix, k.RotatedAt = s.hasher.Hash(id, secret), s.cfg.Prefix, &now
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	if s.metrics != nil {
		s.metrics.ManagedKeyRotations.Inc()
	}
	return k, s.cfg.Prefix + "_" + id + "_" + secret, nil
}
