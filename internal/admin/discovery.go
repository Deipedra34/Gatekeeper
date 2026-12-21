package admin

import (
	"net/http"
	"time"

	"gatekeeper/internal/discovery"
)

// discoveryGroup is one backend group in GET /admin/v1/discovery.
type discoveryGroup struct {
	Group string `json:"group"`
	ID    string `json:"id"`
	// Source is the kind of discovery: dns, file, consul, kubernetes.
	Source      string     `json:"source"`
	LastRefresh *time.Time `json:"last_refresh"`
	LastSuccess *time.Time `json:"last_success"`
	// LastError is the last refresh's error, "" once one succeeds again.
	// It never carries credentials: sources leave tokens out of errors.
	LastError     string            `json:"last_error"`
	Refreshes     uint64            `json:"refreshes"`
	Failures      uint64            `json:"failures"`
	EmptyRejected uint64            `json:"empty_rejected"`
	Rejected      map[string]uint64 `json:"rejected_addresses"`
	// ServingStatic is set while the group's static backends are in use:
	// before the first successful refresh, and, with fallback_to_static,
	// while refreshes fail.
	ServingStatic bool                `json:"serving_static"`
	Instances     []discoveryInstance `json:"instances"`
	Count         int                 `json:"instance_count"`
}

type discoveryInstance struct {
	Address  string            `json:"address"`
	Weight   int               `json:"weight"`
	Priority int               `json:"priority,omitempty"`
	Tags     []string          `json:"tags,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

func newDiscoveryGroup(st discovery.Status) discoveryGroup {
	g := discoveryGroup{
		Group: st.Group, ID: routeID(st.Group), Source: st.Type,
		LastError: st.LastError, Refreshes: st.Refreshes, Failures: st.Failures,
		EmptyRejected: st.EmptyRejected, Rejected: st.Rejected,
		ServingStatic: st.State.Static, Count: len(st.State.Instances),
		Instances: make([]discoveryInstance, 0, len(st.State.Instances)),
	}
	if !st.LastRefresh.IsZero() {
		t := st.LastRefresh.UTC()
		g.LastRefresh = &t
	}
	if !st.LastSuccess.IsZero() {
		t := st.LastSuccess.UTC()
		g.LastSuccess = &t
	}
	for _, inst := range st.State.Instances {
		g.Instances = append(g.Instances, discoveryInstance{
			Address: inst.Address, Weight: inst.Weight, Priority: inst.Priority, Tags: inst.Tags, Metadata: inst.Metadata,
		})
	}
	return g
}

// listDiscovery serves GET /admin/v1/discovery: every backend group that
// takes its backends from service discovery, with its source, last
// refresh and error, and the instances it serves.
func (s *Server) listDiscovery(w http.ResponseWriter, _ *http.Request) {
	groups := []discoveryGroup{}
	for _, g := range s.gw.Discovery().Groups() {
		groups = append(groups, newDiscoveryGroup(g.Status()))
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
}
