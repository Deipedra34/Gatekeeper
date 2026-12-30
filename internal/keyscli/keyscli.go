// Package keyscli implements `gatekeeper keys`: managing API keys from
// the command line, through a running gateway's admin API.
package keyscli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// AdminTokenEnv is the environment variable the admin API token is read
// from. There's no flag for it: other users can see a process's flags.
const AdminTokenEnv = "GATEKEEPER_ADMIN_TOKEN"

const usage = `Usage: gatekeeper keys <command> [flags]

Commands:
  create    create a key and print it, once
  list      list keys, never their secrets
  revoke    revoke a key for good
  rotate    give a key a new secret and print it, once
  import    store hashes of the config file's keys (-from-config)

The admin API's token is read from ` + AdminTokenEnv + `.
Run "gatekeeper keys <command> -h" for a command's flags.
`

type command func(args []string, out, errOut io.Writer) error

var commands = map[string]command{
	"create": create,
	"import": importKeys,
	"list":   listKeys,
	"revoke": revoke,
	"rotate": rotate,
}

// Run runs `gatekeeper keys args...` and returns its exit code.
func Run(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errOut, usage)
		return 2
	}
	cmd, ok := commands[args[0]]
	if !ok {
		fmt.Fprint(errOut, usage)
		return 2
	}
	err := cmd(args[1:], out, errOut)
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		return 2
	}
	fmt.Fprintln(errOut, "gatekeeper keys "+args[0]+":", err)
	return 1
}

// errUsage is a bad command line, which the flag package has already
// complained about.
var errUsage = errors.New("usage")

// client calls the admin API.
type client struct {
	base string
	http http.Client
}

// newFlags returns command name's flags, with the ones every admin API
// command has.
func newFlags(name string, errOut io.Writer) (*flag.FlagSet, *client) {
	fs := flag.NewFlagSet("gatekeeper keys "+name, flag.ContinueOnError)
	fs.SetOutput(errOut)
	c := &client{http: http.Client{Timeout: 15 * time.Second}}
	fs.StringVar(&c.base, "admin", "http://127.0.0.1:9090", "admin API base URL")
	return fs, c
}

// parse parses args into fs, taking exactly want arguments besides the
// flags, which may come before or after them.
func parse(fs *flag.FlagSet, args []string, want ...string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, errUsage
		}
		if fs.NArg() == 0 {
			break
		}
		rest, args = append(rest, fs.Arg(0)), fs.Args()[1:]
	}
	if len(rest) != len(want) {
		if len(want) == 0 {
			return nil, errors.New("unexpected arguments")
		}
		return nil, errors.New("expected " + strings.Join(want, " "))
	}
	return rest, nil
}

// call sends a request to the admin API and decodes its answer into v.
func (c *client) call(method, path string, body, v any) error {
	token := os.Getenv(AdminTokenEnv)
	if token == "" {
		return errors.New("set " + AdminTokenEnv + " to an admin API token")
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(method, strings.TrimRight(c.base, "/")+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error struct{ Message string }
		}
		if json.NewDecoder(resp.Body).Decode(&e) != nil || e.Error.Message == "" {
			return fmt.Errorf("the admin API answered %s", resp.Status)
		}
		return fmt.Errorf("%s (%s)", e.Error.Message, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// list splits a comma-separated flag.
func list(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
