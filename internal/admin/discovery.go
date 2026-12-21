package admin

import (
	"context"
	"errors"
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

// discoveryRefreshWait bounds how long POST
// /admin/v1/discovery/{group}/refresh waits for the forced lookup.
const discoveryRefreshWait = 10 * time.Second

// findDiscoveryGroup resolves the {group} path segment: the group's id
// (see GET /admin/v1/discovery), or its name URL-escaped ("%2Fapi",
// "%2Fapi%23mirror"), or its name without the leading slash.
func (s *Server) findDiscoveryGroup(name string) (*discovery.Group, bool) {
	for _, g := range s.gw.Discovery().Groups() {
		n := g.Name()
		if n == name || n == "/"+name || routeID(n) == name {
			return g, true
		}
	}
	return nil, false
}

// refreshDiscovery serves POST /admin/v1/discovery/{group}/refresh: it
// makes the group look again at once, waits a little for the result,
// and returns the group's status afterwards.
func (s *Server) refreshDiscovery(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("group")
	g, ok := s.findDiscoveryGroup(name)
	if !ok {
		writeError(w, http.StatusNotFound, codeNotFound, "no discovery group "+name+"; see GET /admin/v1/discovery for the groups and their ids")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), discoveryRefreshWait)
	defer cancel()
	st, err := g.Refresh(ctx)
	completed := err == nil
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		writeError(w, http.StatusConflict, codeConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"action": "discovery.refresh", "completed": completed, "group": newDiscoveryGroup(st),
	})
}
