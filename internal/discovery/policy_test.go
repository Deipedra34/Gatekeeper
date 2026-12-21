package discovery

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAddressPolicy_BlocksDangerousRangesByDefault(t *testing.T) {
	p, err := NewAddressPolicy(nil)
	require.NoError(t, err)
	blocked := []string{
		"127.0.0.1:80", "127.10.0.1:8080", // loopback
		"169.254.169.254:80",    // cloud metadata
		"169.254.10.1:443",      // link-local
		"100.100.100.200:80",    // Alibaba metadata
		"168.63.129.16:80",      // Azure WireServer
		"0.0.0.0:80",            // this network
		"224.0.0.1:80",          // multicast
		"255.255.255.255:80",    // broadcast
		"[::1]:80",              // IPv6 loopback
		"[fe80::1]:80",          // IPv6 link-local
		"[fd00:ec2::254]:80",    // AWS metadata over IPv6
		"[::ffff:127.0.0.1]:80", // IPv4-mapped loopback
		"[::ffff:169.254.169.254]:80",
	}
	for _, a := range blocked {
		_, reason := p.Check(a)
		assert.Equal(t, RejectBlocked, reason, a)
	}
	for _, a := range []string{"10.0.0.1:80", "192.168.1.5:8080", "8.8.8.8:53", "[2001:db8::1]:443"} {
		got, reason := p.Check(a)
		assert.Empty(t, reason, a)
		assert.Equal(t, a, got)
	}
}

func TestAddressPolicy_RefusesHostnamesAndInvalidAddresses(t *testing.T) {
	p, err := NewAddressPolicy(nil)
	require.NoError(t, err)
	cases := map[string]string{
		"metadata.google.internal:80": RejectNotIP,
		"localhost:8080":              RejectNotIP,
		"10.0.0.1":                    RejectInvalid,
		"10.0.0.1:0":                  RejectInvalid,
		"10.0.0.1:99999":              RejectInvalid,
		"":                            RejectInvalid,
		"not an address":              RejectInvalid,
	}
	for addr, want := range cases {
		_, reason := p.Check(addr)
		assert.Equal(t, want, reason, addr)
	}
}

func TestAddressPolicy_AllowedCIDRsOverrideAndRestrict(t *testing.T) {
	p, err := NewAddressPolicy([]string{"127.0.0.0/8", "10.1.0.0/16"})
	require.NoError(t, err)

	got, reason := p.Check("127.0.0.1:9000")
	assert.Empty(t, reason, "an explicitly allowed range overrides the default block")
	assert.Equal(t, "127.0.0.1:9000", got)

	_, reason = p.Check("10.1.2.3:80")
	assert.Empty(t, reason)
	_, reason = p.Check("10.2.0.1:80")
	assert.Equal(t, RejectNotAllowed, reason, "outside allowed_cidrs")
	_, reason = p.Check("169.254.169.254:80")
	assert.Equal(t, RejectNotAllowed, reason, "metadata stays out unless allowed")
}

func TestAddressPolicy_CanonicalizesMappedAddresses(t *testing.T) {
	p, err := NewAddressPolicy([]string{"10.0.0.0/8"})
	require.NoError(t, err)
	got, reason := p.Check("[::ffff:10.0.0.7]:80")
	assert.Empty(t, reason)
	assert.Equal(t, "10.0.0.7:80", got)
}

func TestNewAddressPolicy_RejectsBadRanges(t *testing.T) {
	_, err := NewAddressPolicy([]string{"10.0.0.0"})
	assert.Error(t, err)
}
