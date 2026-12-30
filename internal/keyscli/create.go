package keyscli

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"gatekeeper/internal/apikeys"
)

// issued is a created or rotated key.
type issued struct {
	Key string `json:"key"`
	apikeys.PublicKey
}

func create(args []string, out, errOut io.Writer) error {
	fs, c := newFlags("create", errOut)
	var spec apikeys.Spec
	fs.StringVar(&spec.Name, "name", "", "what the key is for (required)")
	fs.StringVar(&spec.Owner, "owner", "", "who it belongs to; limits and quotas count by owner (required)")
	fs.StringVar(&spec.Description, "description", "", "longer description")
	fs.StringVar(&spec.Tier, "tier", "", "rate limit tier (default \"default\")")
	routes := fs.String("routes", "", "comma-separated routes it may call (default all)")
	groups := fs.String("groups", "", "comma-separated route groups it may call")
	methods := fs.String("methods", "", "comma-separated HTTP methods it may use (default all)")
	cidrs := fs.String("cidrs", "", "comma-separated addresses or CIDR ranges it may be used from (default any)")
	expires := fs.Duration("expires-in", 0, "how long it's valid, e.g. 720h (default forever)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if spec.Name == "" || spec.Owner == "" {
		return errors.New("-name and -owner are required")
	}
	if *expires < 0 {
		return errors.New("-expires-in can't be negative")
	}
	if *expires > 0 {
		at := time.Now().Add(*expires).UTC().Truncate(time.Second)
		spec.ExpiresAt = &at
	}
	spec.Scopes = apikeys.Scopes{Routes: list(*routes), Groups: list(*groups), Methods: list(*methods)}
	spec.AllowedCIDRs = list(*cidrs)
	var k issued
	if err := c.call(http.MethodPost, "/admin/v1/keys", spec, &k); err != nil {
		return err
	}
	return printIssued(k, out, errOut)
}

// printIssued writes the key alone to out, so it can be piped somewhere
// safe, and the rest to errOut.
func printIssued(k issued, out, errOut io.Writer) error {
	fmt.Fprintf(errOut, "key %s (owner %s, tier %s). Store it now: it can't be shown again.\n", k.ID, k.Owner, k.Tier)
	_, err := fmt.Fprintln(out, k.Key)
	return err
}
