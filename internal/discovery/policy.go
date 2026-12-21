package discovery

import (
	"fmt"
	"net/netip"
)

// Reasons a discovered address is refused: the "reason" label of
// gatekeeper_discovery_rejected_addresses_total.
const (
	RejectInvalid    = "invalid"     // not ip:port with a port in 1-65535
	RejectNotIP      = "not_ip"      // a hostname: only addresses can be checked
	RejectBlocked    = "blocked"     // in a default blocked range
	RejectNotAllowed = "not_allowed" // outside allowed_cidrs
)

// DefaultBlocked are the ranges no discovered instance may be in unless
// an allowed_cidrs range contains it: where poisoned discovery data
// would point the gateway at itself, the host, or a cloud metadata
// service (server-side request forgery).
var DefaultBlocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // "this network"
	netip.MustParsePrefix("127.0.0.0/8"),        // loopback
	netip.MustParsePrefix("169.254.0.0/16"),     // link-local, incl. 169.254.169.254 (AWS, GCP, Azure, OpenStack metadata)
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
	netip.MustParsePrefix("168.63.129.16/32"),   // Azure WireServer
	netip.MustParsePrefix("224.0.0.0/4"),        // multicast
	netip.MustParsePrefix("255.255.255.255/32"), // broadcast
	netip.MustParsePrefix("::/128"),             // unspecified
	netip.MustParsePrefix("::1/128"),            // loopback
	netip.MustParsePrefix("fe80::/10"),          // link-local
	netip.MustParsePrefix("fd00:ec2::254/128"),  // AWS metadata over IPv6
	netip.MustParsePrefix("ff00::/8"),           // multicast
}

// AddressPolicy decides which discovered addresses a group may use.
type AddressPolicy struct {
	allowed []netip.Prefix
}

// NewAddressPolicy builds the policy for allowed_cidrs (validated by the
// config already; an invalid one is an error here too).
func NewAddressPolicy(allowedCIDRs []string) (*AddressPolicy, error) {
	p := &AddressPolicy{}
	for _, c := range allowedCIDRs {
		prefix, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("discovery: allowed_cidrs: %q is not a CIDR range", c)
		}
		p.allowed = append(p.allowed, prefix.Masked())
	}
	return p, nil
}

// Check returns the canonical "ip:port" of address, or the reason it's
// refused. An address in a default blocked range is refused unless an
// allowed_cidrs range contains it; with allowed_cidrs set, an address in
// none of them is refused.
func (p *AddressPolicy) Check(address string) (string, string) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		// A hostname can't be checked against the ranges; an IP whose
		// port doesn't parse is simply invalid.
		if host, _, ok := splitHostPort(address); ok && !isIP(host) {
			return "", RejectNotIP
		}
		return "", RejectInvalid
	}
	if ap.Port() == 0 {
		return "", RejectInvalid
	}
	ip := ap.Addr().Unmap().WithZone("")
	allowed := p.contains(ip)
	if len(p.allowed) > 0 && !allowed {
		return "", RejectNotAllowed
	}
	if !allowed {
		for _, b := range DefaultBlocked {
			if b.Contains(ip) {
				return "", RejectBlocked
			}
		}
	}
	return netip.AddrPortFrom(ip, ap.Port()).String(), ""
}

func (p *AddressPolicy) contains(ip netip.Addr) bool {
	for _, a := range p.allowed {
		if a.Contains(ip) {
			return true
		}
	}
	return false
}

// splitHostPort reports whether address is host:port with a non-empty
// host and a port, without resolving anything.
func splitHostPort(address string) (host, port string, ok bool) {
	for i := len(address) - 1; i >= 0; i-- {
		if address[i] == ':' {
			host, port = address[:i], address[i+1:]
			return host, port, host != "" && port != ""
		}
	}
	return "", "", false
}

// isIP reports whether host is an IP address, IPv6 in brackets or not.
func isIP(host string) bool {
	if len(host) > 1 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	_, err := netip.ParseAddr(host)
	return err == nil
}
