package discovery

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"gatekeeper/internal/config"
)

// maxConsulResponse bounds a health API answer.
const maxConsulResponse = 16 << 20

// consulEntry is one element of GET /v1/health/service/<name>.
type consulEntry struct {
	Node struct {
		Address    string
		Datacenter string
	}
	Service struct {
		ID      string
		Address string
		Port    int
		Tags    []string
		Meta    map[string]string
		Weights struct {
			Passing int
		}
	}
	Checks []struct {
		CheckID string
		Status  string
	}
}

// consulSource discovers a group's instances in Consul.
type consulSource struct {
	cfg    config.ConsulDiscovery
	base   *url.URL
	client *http.Client
	retry  time.Duration
	env    Env
	// token returns the ACL token to send, "" for none. It's read from
	// the environment or a file, never kept in the config, and never
	// logged or put in an error.
	token func() (string, error)
}

// consulToken returns how cfg's ACL token is read: from the environment
// variable token_env (checked now: it must be set), from token_file
// (read again for every query, so a rotated token is picked up), or not
// at all.
func consulToken(cfg config.ConsulDiscovery) (func() (string, error), error) {
	switch {
	case cfg.TokenEnv != "":
		tok := strings.TrimSpace(os.Getenv(cfg.TokenEnv))
		if tok == "" {
			return nil, fmt.Errorf("consul: environment variable %s named by token_env is empty or unset", cfg.TokenEnv)
		}
		return func() (string, error) { return tok, nil }, nil
	case cfg.TokenFile != "":
		read := func() (string, error) {
			data, err := os.ReadFile(cfg.TokenFile)
			if err != nil {
				return "", fmt.Errorf("consul: reading token_file %s: %w", cfg.TokenFile, errors.Unwrap(err))
			}
			tok := strings.TrimSpace(string(data))
			if tok == "" {
				return "", fmt.Errorf("consul: token_file %s is empty", cfg.TokenFile)
			}
			return tok, nil
		}
		if _, err := read(); err != nil {
			return nil, err
		}
		return read, nil
	default:
		return func() (string, error) { return "", nil }, nil
	}
}

func init() { Register(config.DiscoveryConsul, newConsulSource) }

// consulTLS builds the TLS config for the connection to Consul from its
// tls settings: a CA bundle, a client certificate for mutual TLS, the
// expected server name; nil when TLS is off.
func consulTLS(bt config.BackendTLSConfig, env Env) (*tls.Config, error) {
	if !bt.Enabled {
		return nil, nil
	}
	tc := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         bt.ServerName,
		InsecureSkipVerify: bt.InsecureSkipVerify, //nolint:gosec // opt-in, warned about below
	}
	if bt.CAFile != "" {
		pemBytes, err := os.ReadFile(bt.CAFile)
		if err != nil {
			return nil, fmt.Errorf("consul: tls.ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("consul: tls.ca_file %s contains no valid PEM certificates", bt.CAFile)
		}
		tc.RootCAs = pool
	}
	if bt.ClientCertFile != "" {
		cert, err := tls.LoadX509KeyPair(bt.ClientCertFile, bt.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("consul: tls client certificate %s / key %s: %w", bt.ClientCertFile, bt.ClientKeyFile, err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	if bt.InsecureSkipVerify {
		env.Logger.Printf("discovery: WARNING: group %s: consul.tls.insecure_skip_verify is enabled: Consul's certificate is NOT verified, "+
			"so whoever can intercept the connection can feed the gateway backends", env.Group)
	}
	return tc, nil
}

func newConsulSource(cfg *config.DiscoveryConfig, env Env) (Source, error) {
	base, err := url.Parse(cfg.Consul.Address)
	if err != nil {
		return nil, fmt.Errorf("consul: address: %w", err)
	}
	token, err := consulToken(*cfg.Consul)
	if err != nil {
		return nil, err
	}
	tc, err := consulTLS(cfg.Consul.TLS, env)
	if err != nil {
		return nil, err
	}
	return &consulSource{
		cfg: *cfg.Consul, base: base, retry: cfg.RefreshInterval.Duration, token: token, env: env.WithDefaults(),
		client: &http.Client{Transport: &http.Transport{TLSClientConfig: tc, MaxIdleConns: 2, IdleConnTimeout: time.Minute}},
	}, nil
}

// queryURL is the health API URL for the source's service: a blocking
// query waiting for a change past index, or, for index 0, an immediate
// answer.
func (s *consulSource) queryURL(index uint64) string {
	u := *s.base
	u.Path = "/v1/health/service/" + url.PathEscape(s.cfg.Service)
	q := url.Values{}
	q.Set("passing", "1")
	if s.cfg.Datacenter != "" {
		q.Set("dc", s.cfg.Datacenter)
	}
	for _, t := range s.cfg.Tags {
		q.Add("tag", t) // Consul 1.9+ takes several: all must match
	}
	if index > 0 {
		q.Set("index", strconv.FormatUint(index, 10))
		q.Set("wait", strconv.FormatInt(int64(s.cfg.WaitTime.Duration/time.Second), 10)+"s")
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// query asks Consul for the service's passing instances, blocking until
// they change past index (or the wait time runs out), and returns them
// with the index to wait on next.
func (s *consulSource) query(ctx context.Context, index uint64) ([]Instance, uint64, error) {
	// Consul adds up to wait/16 of jitter to the wait time.
	timeout := s.cfg.WaitTime.Duration + s.cfg.WaitTime.Duration/16 + 10*time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.queryURL(index), nil)
	if err != nil {
		return nil, 0, err
	}
	tok, err := s.token()
	if err != nil {
		return nil, 0, err
	}
	if tok != "" {
		req.Header.Set("X-Consul-Token", tok)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("consul: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, 0, fmt.Errorf("consul: health query for %s answered %s", s.cfg.Service, resp.Status)
	}
	var entries []consulEntry
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxConsulResponse)).Decode(&entries); err != nil {
		return nil, 0, fmt.Errorf("consul: decoding the health query for %s: %w", s.cfg.Service, err)
	}
	next, _ := strconv.ParseUint(resp.Header.Get("X-Consul-Index"), 10, 64)
	return s.instances(entries), next, nil
}

// instances turns health API entries into instances: those whose every
// check passes (the query asks for passing ones; this double-checks), at
// the service's address, or its node's when the service has none.
func (s *consulSource) instances(entries []consulEntry) []Instance {
	var out []Instance
	for _, e := range entries {
		if !allPassing(e) || !hasTags(e.Service.Tags, s.cfg.Tags) {
			continue
		}
		host := e.Service.Address
		if host == "" {
			host = e.Node.Address
		}
		meta := map[string]string{}
		for k, v := range e.Service.Meta {
			meta[k] = v
		}
		if e.Service.ID != "" {
			meta["consul_service_id"] = e.Service.ID
		}
		out = append(out, Instance{
			Address:  net.JoinHostPort(host, strconv.Itoa(e.Service.Port)),
			Weight:   max(e.Service.Weights.Passing, 1),
			Tags:     e.Service.Tags,
			Metadata: meta,
		})
	}
	return out
}

// hasTags reports whether tags includes every one of want. Older Consul
// versions filter on the first tag parameter only, so the source checks
// them all itself.
func hasTags(tags, want []string) bool {
	for _, w := range want {
		if !slices.Contains(tags, w) {
			return false
		}
	}
	return true
}

func allPassing(e consulEntry) bool {
	for _, c := range e.Checks {
		if c.Status != "passing" {
			return false
		}
	}
	return true
}

// Run follows the service with blocking queries: each waits until the
// service's instances change (or wait_time passes), so a change arrives
// within moments. After a failure it waits refresh_interval and starts
// over with an immediate query. A forced refresh abandons the query in
// flight for an immediate one.
func (s *consulSource) Run(ctx context.Context, refresh <-chan struct{}, emit func(Update)) {
	type result struct {
		insts []Instance
		index uint64
		err   error
	}
	// A stopped source (a reload replaced it, or shutdown) leaves no
	// idle connection to Consul behind.
	defer s.client.CloseIdleConnections()
	var index uint64
	for {
		qctx, cancel := context.WithCancel(ctx)
		ch := make(chan result, 1)
		go func(index uint64) {
			insts, next, err := s.query(qctx, index)
			ch <- result{insts, next, err}
		}(index)
		var r result
		select {
		case r = <-ch:
		case <-refresh:
			cancel()
			<-ch
			index = 0
			continue
		case <-ctx.Done():
			cancel()
			<-ch
			return
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		if r.err != nil {
			emit(Update{Err: r.err})
			s.env.Observer.Reconnected(s.env.Group, config.DiscoveryConsul)
			index = 0
			if !wait(ctx, s.retry, refresh) {
				return
			}
			continue
		}
		if index == 0 || r.index != index {
			emit(Update{Instances: r.insts})
		}
		// An index that goes backwards (a Consul restore, a new leader)
		// must not be waited on: start over (Consul's blocking query
		// rules).
		if r.index < index || r.index == 0 {
			index = 0
			if !wait(ctx, time.Second, refresh) {
				return
			}
			continue
		}
		index = r.index
	}
}
