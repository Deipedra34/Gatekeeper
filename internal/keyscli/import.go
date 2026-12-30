package keyscli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"gatekeeper/internal/apikeys"
	"gatekeeper/internal/config"
	"gatekeeper/internal/ratelimiter/store"
)

// importKeys stores hashes of the config's keys. Unlike the other
// commands it writes to the key store itself, so the raw keys never
// cross the network. It never prints them either.
func importKeys(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("gatekeeper keys import", flag.ContinueOnError)
	fs.SetOutput(errOut)
	path := fs.String("config", "configs/config.yaml", "path to YAML config file")
	from := fs.Bool("from-config", false, "import auth.api_keys from the config file (required)")
	dry := fs.Bool("dry-run", false, "show what would be imported, store nothing")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if !*from {
		return errors.New("-from-config is required: it's the only source there is")
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if !cfg.ManagedKeysEnabled() {
		return errors.New("api_keys.managed is not enabled in " + *path)
	}
	m := cfg.APIKeys.Managed
	var st store.Store
	if m.Backend == config.ManagedKeysStore {
		if cfg.Storage.Backend != "redis" {
			return errors.New("managed keys are kept in the gateway's memory with this config, which can't be imported into; use storage.backend redis or api_keys.managed.backend file")
		}
		r := cfg.Storage.Redis
		st = store.NewRedisStore(r.Addr, r.Password, r.DB, r.DialTimeout.Duration)
		defer st.Close()
	}
	pepper, err := apikeys.LoadPepper(m)
	if err != nil {
		return err
	}
	h, err := apikeys.NewHasher(pepper)
	if err != nil {
		return err
	}
	ks, err := apikeys.Open(*m, st)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	done, err := apikeys.ImportConfig(ctx, cfg, ks, h, *dry)
	for _, k := range done {
		what := "imported"
		switch {
		case k.Existed:
			what = "already there"
		case *dry:
			what = "would import"
		}
		fmt.Fprintf(out, "%s: %s (owner %s, tier %s)\n", what, k.ID, k.Owner, k.Tier)
	}
	if err != nil {
		return err
	}
	if !*dry {
		fmt.Fprintln(errOut, "Clients can keep using these keys. Remove them from auth.api_keys and reload to finish: until then the config copy still works, even after a key is revoked.")
	}
	return nil
}
