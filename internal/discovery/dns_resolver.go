package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/miekg/dns"

	"gatekeeper/internal/config"
)

// DNS lookup failures the DNS source tells apart.
var (
	ErrNXDomain = errors.New("NXDOMAIN")
	ErrServFail = errors.New("SERVFAIL")
	ErrNoAnswer = errors.New("no records in the answer")
)

// ipAnswer is one A or AAAA record.
type ipAnswer struct {
	IP  netip.Addr
	TTL time.Duration
}

// resolver looks names up. The DNS source uses a dnsClient; tests use a
// fake.
type resolver interface {
	// LookupIP returns the A (qtype dns.TypeA) or AAAA (dns.TypeAAAA)
	// records of name, following CNAMEs.
	LookupIP(ctx context.Context, name string, qtype uint16) ([]ipAnswer, error)
}

// dnsClient queries nameservers directly, so the gateway sees each
// record's TTL and can tell NXDOMAIN from SERVFAIL, which Go's resolver
// hides.
type dnsClient struct {
	servers []string
	client  *dns.Client
}

// resolvConf is where the system's nameservers are read from when a
// DNS source names none.
var resolvConf = "/etc/resolv.conf"

// newDNSClient builds a client for cfg's nameservers, or the system's.
func newDNSClient(cfg *config.DNSDiscovery) (*dnsClient, error) {
	servers := make([]string, 0, len(cfg.Nameservers))
	for _, ns := range cfg.Nameservers {
		if _, err := netip.ParseAddrPort(ns); err == nil {
			servers = append(servers, ns)
			continue
		}
		servers = append(servers, net.JoinHostPort(ns, "53"))
	}
	if len(servers) == 0 {
		cc, err := dns.ClientConfigFromFile(resolvConf)
		if err != nil {
			return nil, fmt.Errorf("dns: no nameservers configured and %s is unreadable: %w", resolvConf, err)
		}
		for _, s := range cc.Servers {
			servers = append(servers, net.JoinHostPort(s, cc.Port))
		}
		if len(servers) == 0 {
			return nil, fmt.Errorf("dns: no nameservers configured and none in %s", resolvConf)
		}
	}
	return &dnsClient{servers: servers, client: &dns.Client{Timeout: cfg.Timeout.Duration}}, nil
}

// exchange asks the nameservers, in order, about name's qtype records
// until one answers. NXDOMAIN is final; SERVFAIL and network errors move
// on to the next nameserver. A truncated answer is asked again over TCP.
func (c *dnsClient) exchange(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.RecursionDesired = true
	var lastErr error
	for _, server := range c.servers {
		resp, _, err := c.client.ExchangeContext(ctx, q, server)
		if err == nil && resp.Truncated {
			tcp := *c.client
			tcp.Net = "tcp"
			resp, _, err = tcp.ExchangeContext(ctx, q, server)
		}
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		switch resp.Rcode {
		case dns.RcodeSuccess:
			return resp, nil
		case dns.RcodeNameError:
			return nil, ErrNXDomain
		case dns.RcodeServerFailure:
			lastErr = ErrServFail
		default:
			lastErr = fmt.Errorf("rcode %s", dns.RcodeToString[resp.Rcode])
		}
	}
	return nil, lastErr
}

// LookupIP implements resolver.
func (c *dnsClient) LookupIP(ctx context.Context, name string, qtype uint16) ([]ipAnswer, error) {
	resp, err := c.exchange(ctx, name, qtype)
	if err != nil {
		return nil, err
	}
	return ipAnswers(resp.Answer, qtype), nil
}

// ipAnswers collects the A or AAAA records among rrs, whatever name
// they're for: an answer that follows a CNAME lists the alias's records
// under the canonical name.
func ipAnswers(rrs []dns.RR, qtype uint16) []ipAnswer {
	var out []ipAnswer
	for _, rr := range rrs {
		ttl := time.Duration(rr.Header().Ttl) * time.Second
		switch r := rr.(type) {
		case *dns.A:
			if qtype == dns.TypeA {
				if ip, ok := netip.AddrFromSlice(r.A.To4()); ok {
					out = append(out, ipAnswer{IP: ip, TTL: ttl})
				}
			}
		case *dns.AAAA:
			if qtype == dns.TypeAAAA {
				if ip, ok := netip.AddrFromSlice(r.AAAA.To16()); ok {
					out = append(out, ipAnswer{IP: ip, TTL: ttl})
				}
			}
		}
	}
	return out
}

// resolveIPs looks up name's A, AAAA, or both (recordType) and returns
// an instance per address on port, with the smallest TTL seen. Both
// lookups of A_AAAA must fail for it to fail.
func resolveIPs(ctx context.Context, r resolver, name, recordType string, port int) ([]Instance, time.Duration, error) {
	var qtypes []uint16
	switch recordType {
	case config.DNSRecordAAAA:
		qtypes = []uint16{dns.TypeAAAA}
	case config.DNSRecordAAndAAAA:
		qtypes = []uint16{dns.TypeA, dns.TypeAAAA}
	default:
		qtypes = []uint16{dns.TypeA}
	}
	var (
		out   []Instance
		ttl   time.Duration = -1
		errs  []error
		portS = strconv.Itoa(port)
	)
	for _, qt := range qtypes {
		answers, err := r.LookupIP(ctx, name, qt)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s %s: %w", dns.TypeToString[qt], name, err))
			continue
		}
		for _, a := range answers {
			out = append(out, Instance{Address: net.JoinHostPort(a.IP.String(), portS), Weight: 1})
			if ttl < 0 || a.TTL < ttl {
				ttl = a.TTL
			}
		}
	}
	if len(out) == 0 {
		if len(errs) == len(qtypes) {
			return nil, 0, errors.Join(errs...)
		}
		return nil, 0, fmt.Errorf("%s %s: %w", recordType, name, ErrNoAnswer)
	}
	return out, ttl, nil
}
