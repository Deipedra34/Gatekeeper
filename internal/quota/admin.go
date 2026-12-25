package quota

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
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
	// Grants are temporary extra quota.
	Grants []Grant `json:"grants,omitempty"`
}

// Grant is extra quota given to a client for a while: Amount more units
// in one period of one scope, until ExpiresAt. Grants add up, and add to
// whatever limit applies, override included.
type Grant struct {
	ID        string    `json:"id"`
	Scope     string    `json:"scope"`
	Period    string    `json:"period"`
	Amount    int64     `json:"amount"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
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
// with an override, forever (0); with grants only, until the last one
// expires; with neither, not at all.
func (st adminState) ttl(now time.Time) (time.Duration, bool) {
	if len(st.Overrides) > 0 {
		return 0, true
	}
	var last time.Time
	for _, g := range st.Grants {
		if g.ExpiresAt.After(last) {
			last = g.ExpiresAt
		}
	}
	if !last.After(now) {
		return 0, false
	}
	return last.Sub(now), true
}

// apply lays st's override for scope over limits, in place, then adds
// the grants for scope still in force at now to the periods limits has.
func (st adminState) apply(scope string, limits map[string]int64, now time.Time) {
	maps.Copy(limits, st.Overrides[scope])
	for _, g := range st.Grants {
		if g.Scope != scope || !now.Before(g.ExpiresAt) {
			continue
		}
		if n, ok := limits[g.Period]; ok {
			limits[g.Period] = n + g.Amount
		}
	}
}

// dropExpired removes the grants that expired by now.
func (st *adminState) dropExpired(now time.Time) {
	st.Grants = slices.DeleteFunc(st.Grants, func(g Grant) bool { return !now.Before(g.ExpiresAt) })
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

// maxGrants bounds a client's grants in force at once.
const maxGrants = 32

// AddGrant gives client amount more units of period in scope until
// expiresAt, and returns the grant. Like an override, it applies where
// the client has that quota.
func (e *Engine) AddGrant(ctx context.Context, client, scope, period string, amount int64, expiresAt time.Time) (Grant, error) {
	if _, ok := e.policy.scopes[scope]; !ok {
		return Grant{}, fmt.Errorf("quota: no quota %q", scope)
	}
	if _, ok := e.policy.periods[period]; !ok {
		return Grant{}, fmt.Errorf("quota: unknown period %q", period)
	}
	now := e.now()
	if amount <= 0 {
		return Grant{}, errors.New("quota: a grant's amount must be positive")
	}
	if !expiresAt.After(now) {
		return Grant{}, errors.New("quota: a grant must expire in the future")
	}
	g := Grant{
		ID: strconv.FormatInt(now.UnixNano(), 36), Scope: scope, Period: period, Amount: amount,
		CreatedAt: now.UTC(), ExpiresAt: expiresAt.UTC(),
	}
	_, err := e.updateAdmin(ctx, client, func(st *adminState) error {
		st.dropExpired(now)
		if len(st.Grants) >= maxGrants {
			return fmt.Errorf("quota: client already has %d grants in force", maxGrants)
		}
		st.Grants = append(st.Grants, g)
		return nil
	})
	return g, err
}
