// Package discovery keeps backend groups in step with a service
// registry: DNS (A, AAAA, and SRV records), a watched file, Consul's
// health API, or, in builds with the kubernetes tag, Kubernetes
// EndpointSlices.
//
// A source reports instances; a Group filters them (allowed address
// ranges, max_instances), refuses results that would empty a healthy
// group, keeps the last known good set while its source fails, and
// publishes each change, with the diff from the previous set, to the
// load balancer pools that use it. A Manager owns every group and keeps
// a group running across config reloads that leave its settings alone.
package discovery

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Instance is one discovered backend.
type Instance struct {
	// Address is the instance's "ip:port" (IPv6 in brackets).
	Address string
	// Weight is its relative share of traffic, >= 1.
	Weight int
	// Priority orders SRV targets: lower is preferred. Sources without
	// priorities leave it 0.
	Priority int
	// Tags and Metadata are what the registry says about the instance,
	// kept for the admin API.
	Tags     []string
	Metadata map[string]string
}

// Normalize returns in sorted by address, with weights of at least 1 and
// each address once (the first occurrence wins).
func Normalize(in []Instance) []Instance {
	out := make([]Instance, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, inst := range in {
		if seen[inst.Address] {
			continue
		}
		seen[inst.Address] = true
		if inst.Weight < 1 {
			inst.Weight = 1
		}
		out = append(out, inst)
	}
	slices.SortFunc(out, func(a, b Instance) int { return strings.Compare(a.Address, b.Address) })
	return out
}

// Diff is how one instance set differs from the previous one.
type Diff struct {
	Added   []Instance
	Removed []Instance
	// Changed are instances still present whose weight changed; they
	// carry their new weight.
	Changed []Instance
}

// Compare returns the diff from old to next, both normalized.
func Compare(old, next []Instance) Diff {
	before := make(map[string]Instance, len(old))
	for _, inst := range old {
		before[inst.Address] = inst
	}
	var d Diff
	for _, inst := range next {
		prev, ok := before[inst.Address]
		switch {
		case !ok:
			d.Added = append(d.Added, inst)
		case prev.Weight != inst.Weight || !slices.Equal(prev.Tags, inst.Tags) || !maps.Equal(prev.Metadata, inst.Metadata):
			d.Changed = append(d.Changed, inst)
		}
		delete(before, inst.Address)
	}
	for _, inst := range old {
		if _, gone := before[inst.Address]; gone {
			d.Removed = append(d.Removed, inst)
		}
	}
	return d
}

// Empty reports whether nothing changed.
func (d Diff) Empty() bool {
	return len(d.Added) == 0 && len(d.Removed) == 0 && len(d.Changed) == 0
}

// maxDiffEntries caps how many instances String lists per kind.
const maxDiffEntries = 8

// String renders the diff compactly for a log line, e.g.
// "+10.0.0.7:80 -10.0.0.5:80 ~10.0.0.6:80(w=3)", listing at most a few
// instances of each kind and counting the rest.
func (d Diff) String() string {
	var b strings.Builder
	write := func(sign string, list []Instance, weight bool) {
		for i, inst := range list {
			if i == maxDiffEntries {
				fmt.Fprintf(&b, " %s%d more", sign, len(list)-i)
				return
			}
			if b.Len() > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(sign + inst.Address)
			if weight {
				b.WriteString("(w=" + strconv.Itoa(inst.Weight) + ")")
			}
		}
	}
	write("+", d.Added, false)
	write("-", d.Removed, false)
	write("~", d.Changed, true)
	return b.String()
}
