package discovery

import "time"

// Observer is told what the discovery groups do, for metrics. Its
// methods are called on the groups' goroutines and must not block.
type Observer interface {
	// Refreshed reports one result of group's source: ok when it gave
	// the group a usable set of instances (an empty one included, with
	// allow_empty), at the time it came in.
	Refreshed(group, source string, ok bool, at time.Time)

	// Changed reports a change to group's instances: how many it has
	// now, and how many were added and removed.
	Changed(group, source string, instances, added, removed int)

	// EmptyRejected reports that group refused an empty result
	// (allow_empty is off) and kept its instances.
	EmptyRejected(group, source string)

	// AddressRejected reports an address group's source reported that
	// the address policy refused, and why: invalid, not_ip, blocked, or
	// not_allowed.
	AddressRejected(group, source, reason string)

	// DNSLookup reports how long one DNS lookup of group's took, by
	// record type (A, AAAA, A_AAAA, SRV), whether it succeeded or not.
	DNSLookup(group, recordType string, took time.Duration)

	// Reconnected reports that group's watch or blocking query dropped
	// and was started again.
	Reconnected(group, source string)

	// Stopped reports that group stopped (a reload dropped or replaced
	// it, or shutdown), so its gauges can go.
	Stopped(group, source string)
}

// nopObserver observes nothing.
type nopObserver struct{}

func (nopObserver) Refreshed(string, string, bool, time.Time) {}
func (nopObserver) Changed(string, string, int, int, int)     {}
func (nopObserver) EmptyRejected(string, string)              {}
func (nopObserver) AddressRejected(string, string, string)    {}
func (nopObserver) DNSLookup(string, string, time.Duration)   {}
func (nopObserver) Reconnected(string, string)                {}
func (nopObserver) Stopped(string, string)                    {}
