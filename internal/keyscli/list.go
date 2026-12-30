package keyscli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"text/tabwriter"
	"time"

	"gatekeeper/internal/apikeys"
)

func listKeys(args []string, out, errOut io.Writer) error {
	fs, c := newFlags("list", errOut)
	owner := fs.String("owner", "", "only this owner's keys")
	tier := fs.String("tier", "", "only this tier's keys")
	status := fs.String("status", "", "only active, disabled, revoked, or expired keys")
	asJSON := fs.Bool("json", false, "print JSON instead of a table")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	keys := []apikeys.PublicKey{}
	q := url.Values{"owner": {*owner}, "tier": {*tier}, "status": {*status}, "limit": {"1000"}}
	for {
		var page struct {
			Keys []apikeys.PublicKey `json:"keys"`
			Next string              `json:"next_cursor"`
		}
		if err := c.call(http.MethodGet, "/admin/v1/keys?"+q.Encode(), nil, &page); err != nil {
			return err
		}
		keys = append(keys, page.Keys...)
		if page.Next == "" {
			break
		}
		q.Set("cursor", page.Next)
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(keys)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tOWNER\tTIER\tSTATUS\tEXPIRES\tLAST USED")
	for _, k := range keys {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", k.ID, k.Name, k.Owner, k.Tier, k.Status, when(k.ExpiresAt), when(k.LastUsedAt))
	}
	return w.Flush()
}

func when(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}
