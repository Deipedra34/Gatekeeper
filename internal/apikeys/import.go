package apikeys

import (
	"context"
	"errors"
	"time"

	"gatekeeper/internal/config"
)

// Imported is what became of one config key. It never holds the key.
type Imported struct {
	ID    string `json:"id"`
	Owner string `json:"owner"`
	Tier  string `json:"tier"`
	// Existed is set for a key imported before, left as it was.
	Existed bool `json:"existed"`
}

// ImportConfig stores the hash of every key in cfg's auth.api_keys, so
// clients can go on using them once they're gone from the config file.
// Each gets its tier from rate_limit.clients, and an owner of its own,
// imported-<id>, so its limits stay its own. Running it again skips the
// keys already there. With dry set, nothing is stored.
func ImportConfig(ctx context.Context, cfg *config.Config, ks Store, h *Hasher, dry bool) ([]Imported, error) {
	var out []Imported
	now := time.Now().UTC()
	for _, raw := range cfg.Auth.APIKeys {
		prefix, id, secret, err := split(raw)
		if err != nil {
			return out, errors.New("auth.api_keys has a key that's empty or longer than 512 characters")
		}
		tier := "default"
		if t, ok := cfg.RateLimit.Clients[raw]; ok && cfg.RateLimit.Scope == "api_key" {
			tier = t
		}
		im := Imported{ID: id, Owner: "imported-" + id, Tier: tier}
		k := &Key{
			ID: id, Name: "imported " + id, Description: "Imported from auth.api_keys.", Owner: im.Owner, Tier: tier,
			CreatedAt: now, CreatedBy: "import", Status: StatusActive, Prefix: prefix, Hash: h.Hash(id, secret),
		}
		if dry {
			_, err = ks.Get(ctx, id)
			im.Existed = err == nil
			if errors.Is(err, ErrNotFound) {
				err = nil
			}
		} else if err = ks.Create(ctx, k); errors.Is(err, ErrExists) {
			im.Existed, err = true, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, im)
	}
	return out, nil
}
