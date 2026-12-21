package discovery

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gatekeeper/internal/config"
)

// fakeResolver answers from tables; a missing name is NXDOMAIN.
type fakeResolver struct {
	mu      sync.Mutex
	ips     map[string]map[uint16][]ipAnswer
	srv     map[string][]srvAnswer
	errs    map[string]error
	lookups int
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{ips: map[string]map[uint16][]ipAnswer{}, srv: map[string][]srvAnswer{}, errs: map[string]error{}}
}

func (r *fakeResolver) setIPs(name string, qtype uint16, ttl time.Duration, ips ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ips[name] == nil {
		r.ips[name] = map[uint16][]ipAnswer{}
	}
	var out []ipAnswer
	for _, ip := range ips {
		out = append(out, ipAnswer{IP: netip.MustParseAddr(ip), TTL: ttl})
	}
	r.ips[name][qtype] = out
}

func (r *fakeResolver) setErr(name string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		delete(r.errs, name)
		return
	}
	r.errs[name] = err
}

func (r *fakeResolver) LookupIP(_ context.Context, name string, qtype uint16) ([]ipAnswer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lookups++
	if err := r.errs[name]; err != nil {
		return nil, err
	}
	byType, ok := r.ips[name]
	if !ok {
		return nil, ErrNXDomain
	}
	return byType[qtype], nil
}

func (r *fakeResolver) LookupSRV(_ context.Context, name string) ([]srvAnswer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lookups++
	if err := r.errs[name]; err != nil {
		return nil, err
	}
	recs, ok := r.srv[name]
	if !ok {
		return nil, ErrNXDomain
	}
	return recs, nil
}

func dnsTestSource(r srvResolver, mod func(*config.DNSDiscovery)) *dnsSource {
	cfg := config.DNSDiscovery{
		Name: "api.internal", RecordType: config.DNSRecordA, Port: 8080,
		Timeout:  config.Duration{Duration: time.Second},
		MinTTL:   config.Duration{Duration: 5 * time.Second},
		MaxTTL:   config.Duration{Duration: 5 * time.Minute},
		StaleTTL: config.Duration{Duration: time.Minute},
	}
	if mod != nil {
		mod(&cfg)
	}
	return &dnsSource{cfg: cfg, retry: time.Second, resolver: r, now: time.Now, env: Env{Group: "/api"}.WithDefaults()}
}

func instAddrs(in []Instance) []string {
	out := make([]string, len(in))
	for i, inst := range in {
		out[i] = inst.Address
	}
	return out
}

func TestDNS_ARecordsWithTTLBounds(t *testing.T) {
	r := newFakeResolver()
	r.setIPs("api.internal", dns.TypeA, time.Second, "10.0.0.1", "10.0.0.2")
	s := dnsTestSource(r, nil)

	insts, ttl, err := s.lookup(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.0.1:8080", "10.0.0.2:8080"}, instAddrs(insts))
	assert.Equal(t, 5*time.Second, ttl, "a 1s TTL is raised to min_ttl")

	r.setIPs("api.internal", dns.TypeA, 24*time.Hour, "10.0.0.1")
	_, ttl, err = s.lookup(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 5*time.Minute, ttl, "a day-long TTL is capped at max_ttl")

	r.setIPs("api.internal", dns.TypeA, 30*time.Second, "10.0.0.1")
	_, ttl, _ = s.lookup(context.Background())
	assert.Equal(t, 30*time.Second, ttl, "a TTL within bounds is kept")
}

func TestDNS_AAAAAndBoth(t *testing.T) {
	r := newFakeResolver()
	r.setIPs("api.internal", dns.TypeAAAA, time.Minute, "2001:db8::1")
	s := dnsTestSource(r, func(c *config.DNSDiscovery) { c.RecordType = config.DNSRecordAAAA })
	insts, _, err := s.lookup(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"[2001:db8::1]:8080"}, instAddrs(insts))

	// A_AAAA: one family answering is enough; the smaller TTL wins.
	r.setIPs("api.internal", dns.TypeA, 10*time.Second, "10.0.0.1")
	s = dnsTestSource(r, func(c *config.DNSDiscovery) { c.RecordType = config.DNSRecordAAndAAAA })
	insts, ttl, err := s.lookup(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.0.1:8080", "[2001:db8::1]:8080"}, instAddrs(insts))
	assert.Equal(t, 10*time.Second, ttl)
}

func TestDNS_EmptyAnswerIsAnError(t *testing.T) {
	r := newFakeResolver()
	r.setIPs("api.internal", dns.TypeA, time.Minute) // NOERROR, no records
	_, _, err := dnsTestSource(r, nil).lookup(context.Background())
	assert.ErrorIs(t, err, ErrNoAnswer)
}

func TestDNS_SRVPriorityAndWeight(t *testing.T) {
	r := newFakeResolver()
	r.srv["_http._tcp.api.internal"] = []srvAnswer{
		{Target: "a.internal.", Port: 8081, Priority: 10, Weight: 60, TTL: 30 * time.Second,
			IPs: []ipAnswer{{IP: netip.MustParseAddr("10.0.0.1"), TTL: 20 * time.Second}}},
		{Target: "b.internal.", Port: 8082, Priority: 10, Weight: 0, TTL: 30 * time.Second}, // looked up
		{Target: "backup.internal.", Port: 9000, Priority: 20, Weight: 100, TTL: time.Second,
			IPs: []ipAnswer{{IP: netip.MustParseAddr("10.0.9.9"), TTL: time.Second}}},
		{Target: ".", Port: 0, Priority: 0}, // "not available here"
	}
	r.setIPs("b.internal.", dns.TypeA, 15*time.Second, "10.0.0.2")
	s := dnsTestSource(r, func(c *config.DNSDiscovery) {
		c.Name, c.RecordType, c.Port = "_http._tcp.api.internal", config.DNSRecordSRV, 0
	})
	insts, ttl, err := s.lookup(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []Instance{
		{Address: "10.0.0.1:8081", Weight: 60, Priority: 10},
		{Address: "10.0.0.2:8082", Weight: 1, Priority: 10}, // weight 0 still gets a share
	}, insts, "only the preferred priority is used while it resolves")
	assert.Equal(t, 15*time.Second, ttl, "the smallest TTL of the records used")

	// The preferred targets stop resolving: the backup priority serves.
	r.srv["_http._tcp.api.internal"] = r.srv["_http._tcp.api.internal"][1:]
	r.setErr("b.internal.", ErrServFail)
	insts, ttl, err = s.lookup(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.9.9:9000"}, instAddrs(insts))
	assert.Equal(t, 5*time.Second, ttl, "bounded by min_ttl")
}

func TestDNS_SRVWithNoResolvableTarget(t *testing.T) {
	r := newFakeResolver()
	r.srv["_x._tcp.api.internal"] = []srvAnswer{{Target: "gone.internal.", Port: 1, Priority: 1}}
	s := dnsTestSource(r, func(c *config.DNSDiscovery) {
		c.Name, c.RecordType, c.Port = "_x._tcp.api.internal", config.DNSRecordSRV, 0
	})
	_, _, err := s.lookup(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNXDomain)
}

func TestDNS_FailuresKeepTheLastAnswerForStaleTTL(t *testing.T) {
	for _, failure := range []error{ErrNXDomain, ErrServFail, ErrNoAnswer} {
		t.Run(failure.Error(), func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0)
			s := dnsTestSource(newFakeResolver(), nil)
			s.now = func() time.Time { return now }

			u := s.result(nil, failure)
			assert.False(t, u.Expired, "never answered: the group keeps its static backends, not an expiry")

			u = s.result([]Instance{{Address: "10.0.0.1:80"}}, nil)
			assert.NoError(t, u.Err)

			u = s.result(nil, failure)
			assert.ErrorIs(t, u.Err, failure)
			assert.False(t, u.Expired, "within stale_ttl of the first failure")
			now = now.Add(59 * time.Second)
			assert.False(t, s.result(nil, failure).Expired)
			now = now.Add(2 * time.Second)
			assert.True(t, s.result(nil, failure).Expired, "stale_ttl after the first failure")

			s.result([]Instance{{Address: "10.0.0.1:80"}}, nil)
			now = now.Add(time.Hour)
			assert.False(t, s.result(nil, failure).Expired, "a success restarts the clock")
		})
	}
}

func TestDNS_RunLooksUpInTheBackgroundAndOnRefresh(t *testing.T) {
	r := newFakeResolver()
	r.setIPs("api.internal", dns.TypeA, time.Hour, "10.0.0.1")
	obs := &lookupObserver{}
	s := dnsTestSource(r, nil)
	s.env.Observer = obs

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	refresh := make(chan struct{}, 1)
	updates := make(chan Update, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx, refresh, func(u Update) { updates <- u })
	}()

	u := <-updates
	assert.Equal(t, []string{"10.0.0.1:8080"}, instAddrs(u.Instances))

	r.setIPs("api.internal", dns.TypeA, time.Hour, "10.0.0.1", "10.0.0.2")
	refresh <- struct{}{}
	u = <-updates
	assert.Equal(t, []string{"10.0.0.1:8080", "10.0.0.2:8080"}, instAddrs(u.Instances), "a refresh doesn't wait for the TTL")

	cancel()
	<-done
	obs.mu.Lock()
	assert.GreaterOrEqual(t, obs.lookups, 2)
	obs.mu.Unlock()
}

type lookupObserver struct {
	nopObserver
	mu      sync.Mutex
	lookups int
}

func (o *lookupObserver) DNSLookup(group, recordType string, _ time.Duration) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if group == "/api" && recordType == config.DNSRecordA {
		o.lookups++
	}
}

// dnsServer runs a DNS server on 127.0.0.1 answering with handler.
func dnsServer(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	l, err := net.Listen("tcp", pc.LocalAddr().String())
	require.NoError(t, err)
	udp := &dns.Server{PacketConn: pc, Handler: handler}
	tcp := &dns.Server{Listener: l, Handler: handler}
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udp.Shutdown()
		_ = tcp.Shutdown()
	})
	return pc.LocalAddr().String()
}

func TestDNSClient_AgainstARealServer(t *testing.T) {
	var mu sync.Mutex
	var overTCP bool
	addr := dnsServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		q := req.Question[0]
		switch q.Name {
		case "api.internal.":
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 42}, A: net.ParseIP("10.0.0.5")})
		case "big.internal.":
			if w.RemoteAddr().Network() == "udp" {
				m.Truncated = true
			} else {
				mu.Lock()
				overTCP = true
				mu.Unlock()
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("10.0.0.6")})
			}
		case "broken.internal.":
			m.Rcode = dns.RcodeServerFailure
		default:
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})
	c, err := newDNSClient(&config.DNSDiscovery{Nameservers: []string{addr}, Timeout: config.Duration{Duration: time.Second}})
	require.NoError(t, err)
	ctx := context.Background()

	got, err := c.LookupIP(ctx, "api.internal", dns.TypeA)
	require.NoError(t, err)
	assert.Equal(t, []ipAnswer{{IP: netip.MustParseAddr("10.0.0.5"), TTL: 42 * time.Second}}, got)

	got, err = c.LookupIP(ctx, "big.internal", dns.TypeA)
	require.NoError(t, err)
	assert.Len(t, got, 1)
	mu.Lock()
	assert.True(t, overTCP, "a truncated answer is asked again over TCP")
	mu.Unlock()

	_, err = c.LookupIP(ctx, "missing.internal", dns.TypeA)
	assert.ErrorIs(t, err, ErrNXDomain)
	_, err = c.LookupIP(ctx, "broken.internal", dns.TypeA)
	assert.ErrorIs(t, err, ErrServFail)
}

func TestDNSClient_SERVFAILMovesOnToTheNextNameserver(t *testing.T) {
	failing := dnsServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
	})
	working := dnsServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5}, A: net.ParseIP("10.0.0.8")})
		_ = w.WriteMsg(m)
	})
	c, err := newDNSClient(&config.DNSDiscovery{Nameservers: []string{failing, working}, Timeout: config.Duration{Duration: time.Second}})
	require.NoError(t, err)
	got, err := c.LookupIP(context.Background(), "api.internal", dns.TypeA)
	require.NoError(t, err)
	assert.Equal(t, "10.0.0.8", got[0].IP.String())
}

func TestDNSClient_NoNameservers(t *testing.T) {
	old := resolvConf
	resolvConf = "/nonexistent/resolv.conf"
	defer func() { resolvConf = old }()
	_, err := newDNSClient(&config.DNSDiscovery{})
	assert.True(t, err != nil && !errors.Is(err, ErrNXDomain))
}
