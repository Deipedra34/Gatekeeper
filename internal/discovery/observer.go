package discovery

import "time"

// Observer is told what the discovery groups do, for metrics. Its
// methods are called on the groups' goroutines and must not block.
type Observer interface {
	// Refreshed reports one result of group's source: ok when it gave
	// the group a usable set of instances (an empty one included, with
	// allow_empty), at the time it came in.
	Refreshed(group, source string, ok bool, at time.Time)
}

// nopObserver observes nothing.
type nopObserver struct{}

func (nopObserver) Refreshed(string, string, bool, time.Time) {}
