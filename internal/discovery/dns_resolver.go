package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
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
			ttl = minTTL(ttl, a.TTL)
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

// srvAnswer is one SRV record, with the addresses of its target the
// nameserver included in the additional section, if any.
type srvAnswer struct {
	Target   string
	Port     uint16
	Priority uint16
	Weight   uint16
	TTL      time.Duration
	IPs      []ipAnswer
}

// srvResolver is a resolver that also looks up SRV records.
type srvResolver interface {
	resolver
	LookupSRV(ctx context.Context, name string) ([]srvAnswer, error)
}

// LookupSRV implements srvResolver.
func (c *dnsClient) LookupSRV(ctx context.Context, name string) ([]srvAnswer, error) {
	resp, err := c.exchange(ctx, name, dns.TypeSRV)
	if err != nil {
		return nil, err
	}
	extra := map[string][]ipAnswer{}
	for _, rr := range resp.Extra {
		name := dns.CanonicalName(rr.Header().Name)
		extra[name] = append(extra[name], ipAnswers([]dns.RR{rr}, rr.Header().Rrtype)...)
	}
	var out []srvAnswer
	for _, rr := range resp.Answer {
		srv, ok := rr.(*dns.SRV)
		if !ok {
			continue
		}
		out = append(out, srvAnswer{
			Target: srv.Target, Port: srv.Port, Priority: srv.Priority, Weight: srv.Weight,
			TTL: time.Duration(srv.Hdr.Ttl) * time.Second,
			IPs: extra[dns.CanonicalName(srv.Target)],
		})
	}
	return out, nil
}

// resolveSRV looks up name's SRV records and returns an instance per
// address of each target of the most preferred (lowest) priority, with
// the target's port and weight; the other priorities are backups the
// gateway doesn't use while a preferred target resolves. A target whose
// addresses weren't in the answer is looked up (A and AAAA). The TTL is
// the smallest of every record used.
func resolveSRV(ctx context.Context, r srvResolver, name string) ([]Instance, time.Duration, error) {
	records, err := r.LookupSRV(ctx, name)
	if err != nil {
		return nil, 0, fmt.Errorf("SRV %s: %w", name, err)
	}
	byPriority := map[uint16][]srvAnswer{}
	var priorities []uint16
	for _, rec := range records {
		if rec.Target == "." || rec.Port == 0 {
			continue // "service not available here" (RFC 2782)
		}
		if _, seen := byPriority[rec.Priority]; !seen {
			priorities = append(priorities, rec.Priority)
		}
		byPriority[rec.Priority] = append(byPriority[rec.Priority], rec)
	}
	slices.Sort(priorities)
	var errs []error
	for _, prio := range priorities {
		var out []Instance
		ttl := time.Duration(-1)
		for _, rec := range byPriority[prio] {
			ips := rec.IPs
			if len(ips) == 0 {
				for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
					answers, err := r.LookupIP(ctx, rec.Target, qt)
					if err != nil {
						errs = append(errs, fmt.Errorf("%s %s: %w", dns.TypeToString[qt], rec.Target, err))
						continue
					}
					ips = append(ips, answers...)
				}
			}
			for _, ip := range ips {
				out = append(out, Instance{
					Address:  net.JoinHostPort(ip.IP.String(), strconv.Itoa(int(rec.Port))),
					Weight:   max(int(rec.Weight), 1),
					Priority: int(prio),
				})
				ttl = minTTL(ttl, ip.TTL)
			}
			if len(ips) > 0 {
				ttl = minTTL(ttl, rec.TTL)
			}
		}
		if len(out) > 0 {
			return out, ttl, nil
		}
	}
	if len(errs) > 0 {
		return nil, 0, fmt.Errorf("SRV %s: no target resolved: %w", name, errors.Join(errs...))
	}
	return nil, 0, fmt.Errorf("SRV %s: %w", name, ErrNoAnswer)
}

func minTTL(a, b time.Duration) time.Duration {
	if a < 0 || b < a {
		return b
	}
	return a
}
