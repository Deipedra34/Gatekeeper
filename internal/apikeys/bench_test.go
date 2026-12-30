package apikeys

import "testing"

// BenchmarkVerify_Cached is the cost managed keys add to a request whose
// key is cached: parsing, one HMAC, two constant-time comparisons, and
// the status, CIDR, and scope checks.
func BenchmarkVerify_Cached(b *testing.B) {
	s, _, _ := newTestService(b, testConfig(), nil)
	_, full := mustCreate(b, s, func(sp *Spec) {
		sp.Scopes = Scopes{Routes: []string{"/a"}, Methods: []string{"GET"}}
		sp.AllowedCIDRs = []string{"192.0.2.0/24"}
	})
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if !verify(s, full).OK() {
				b.Error("refused")
				return
			}
		}
	})
}
