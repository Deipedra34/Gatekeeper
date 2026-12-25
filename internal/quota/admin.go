package quota

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"gatekeeper/internal/config"
	"gatekeeper/internal/ratelimiter/store"
)

// adminState is what the admin API set for one client: its overrides and
// grants. It's kept in the store under quota-admin:<client>, so every
// instance applies it, and so it outlives reloads and restarts (with
// Redis) the way counters do. Config overrides are separate: they come
// and go with the config file.
type adminState struct {
	// Overrides are limits by scope, laid over the tier's and any config
	// override's.
	Overrides map[string]config.QuotaLimits `json:"overrides,omitempty"`
}

const adminPrefix = "quota-admin:"

func adminKey(client string) string { return adminPrefix + client }

// maxAdminUpdates bounds the compare-and-swap retries of one update.
const maxAdminUpdates = 16

// loadAdmin reads client's admin state; none is an empty one.
func (e *Engine) loadAdmin(ctx context.Context, client string) (adminState, []byte, error) {
	var st adminState
	raw, err := e.st.Load(ctx, adminKey(client))
	if errors.Is(err, store.ErrNotFound) {
		return st, nil, nil
	}
	if err != nil {
		return st, nil, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return adminState{}, raw, fmt.Errorf("quota: admin state of %s is corrupt: %w", client, err)
	}
	return st, raw, nil
}

// updateAdmin applies fn to client's admin state and stores the result,
// retrying when another instance updated it at the same time.
func (e *Engine) updateAdmin(ctx context.Context, client string, fn func(*adminState) error) (adminState, error) {
	for range maxAdminUpdates {
		st, raw, err := e.loadAdmin(ctx, client)
		if err != nil {
			return st, err
		}
		if err := fn(&st); err != nil {
			return st, err
		}
		ttl, keep := st.ttl(e.now())
		if !keep {
			if raw != nil {
				if err := e.st.Delete(ctx, adminKey(client)); err != nil {
					return st, err
				}
			}
			return st, nil
		}
		next, err := json.Marshal(st)
		if err != nil {
			return st, err
		}
		ok, err := e.st.CompareAndSwap(ctx, adminKey(client), raw, next, ttl)
		if err != nil {
			return st, err
		}
		if ok {
			return st, nil
		}
	}
	return adminState{}, errors.New("quota: too many concurrent updates; try again")
}

// ttl is how long st must be kept, and whether it must be kept at all:
// overrides forever (0), nothing not at all.
func (st adminState) ttl(time.Time) (time.Duration, bool) {
	if len(st.Overrides) > 0 {
		return 0, true
	}
	return 0, false
}

// apply lays st's override for scope over limits, in place.
func (st adminState) apply(scope string, limits map[string]int64) {
	maps.Copy(limits, st.Overrides[scope])
}

// SetOverride stores limits as client's own in scope (AccountScope or a
// group), in place of its tier's and any config override's for the
// periods they name. Empty limits clear the override.
//
// An override changes the limits of a quota the client has: one its tier
// or a config override gives it on a route. A tier without a quota is
// never looked up, which is what keeps it free of any overhead, so an
// override there doesn't apply until the tier has one.
func (e *Engine) SetOverride(ctx context.Context, client, scope string, limits config.QuotaLimits) error {
	if _, ok := e.policy.scopes[scope]; !ok {
		return fmt.Errorf("quota: no quota %q", scope)
	}
	for period, n := range limits {
		if _, ok := e.policy.periods[period]; !ok {
			return fmt.Errorf("quota: unknown period %q", period)
		}
		if n < 0 {
			return fmt.Errorf("quota: a limit can't be negative")
		}
	}
	_, err := e.updateAdmin(ctx, client, func(st *adminState) error {
		if len(limits) == 0 {
			delete(st.Overrides, scope)
			return nil
		}
		if st.Overrides == nil {
			st.Overrides = map[string]config.QuotaLimits{}
		}
		st.Overrides[scope] = maps.Clone(limits)
		return nil
	})
	return err
}
