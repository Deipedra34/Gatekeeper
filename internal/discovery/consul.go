package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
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
}

func init() { Register(config.DiscoveryConsul, newConsulSource) }

func newConsulSource(cfg *config.DiscoveryConfig, _ Env) (Source, error) {
	base, err := url.Parse(cfg.Consul.Address)
	if err != nil {
		return nil, fmt.Errorf("consul: address: %w", err)
	}
	return &consulSource{
		cfg: *cfg.Consul, base: base, retry: cfg.RefreshInterval.Duration,
		client: &http.Client{Transport: &http.Transport{Proxy: nil, MaxIdleConns: 2, IdleConnTimeout: time.Minute}},
	}, nil
}

// queryURL is the health API URL for the source's service.
func (s *consulSource) queryURL() string {
	u := *s.base
	u.Path = "/v1/health/service/" + url.PathEscape(s.cfg.Service)
	q := url.Values{}
	q.Set("passing", "1")
	u.RawQuery = q.Encode()
	return u.String()
}

// query asks Consul for the service's passing instances.
func (s *consulSource) query(ctx context.Context) ([]Instance, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.queryURL(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("consul: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, fmt.Errorf("consul: health query for %s answered %s", s.cfg.Service, resp.Status)
	}
	var entries []consulEntry
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxConsulResponse)).Decode(&entries); err != nil {
		return nil, fmt.Errorf("consul: decoding the health query for %s: %w", s.cfg.Service, err)
	}
	return s.instances(entries), nil
}

// instances turns health API entries into instances: those whose every
// check passes (the query asks for passing ones; this double-checks), at
// the service's address, or its node's when the service has none.
func (s *consulSource) instances(entries []consulEntry) []Instance {
	var out []Instance
	for _, e := range entries {
		if !allPassing(e) {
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

func allPassing(e consulEntry) bool {
	for _, c := range e.Checks {
		if c.Status != "passing" {
			return false
		}
	}
	return true
}

// Run asks Consul for the service's instances every refresh_interval.
func (s *consulSource) Run(ctx context.Context, refresh <-chan struct{}, emit func(Update)) {
	for {
		insts, err := s.query(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			emit(Update{Err: err})
		} else {
			emit(Update{Instances: insts})
		}
		if !wait(ctx, s.retry, refresh) {
			return
		}
	}
}
