package apikeys

import "net/netip"

// allowsIP reports whether k may be used from ip: anywhere without
// allowed_cidrs, otherwise only from inside one of them. An address that
// couldn't be worked out, or a range that doesn't parse, allows nothing.
func (k *Key) allowsIP(ip netip.Addr) bool {
	if len(k.AllowedCIDRs) == 0 {
		return true
	}
	ip = ip.Unmap()
	for _, c := range k.AllowedCIDRs {
		if p, err := netip.ParsePrefix(c); err == nil && ip.IsValid() && p.Contains(ip) {
			return true
		}
	}
	return false
}
