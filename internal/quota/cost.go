package quota

import (
	"strings"

	"gatekeeper/internal/config"
)

// Request describes a request the way cost rules match it.
type Request struct {
	// Route is the label of the route it matched.
	Route string
	// Method is its HTTP method.
	Method string
	// GRPCMethod is a gRPC call's full method, "/package.Service/Method";
	// "" for anything else.
	GRPCMethod string
	// WebSocket is set on a WebSocket handshake.
	WebSocket bool
}

// Costs are the compiled quotas.costs rules.
type Costs struct {
	byRoute map[string][]costRule
}

type costRule struct {
	methods   map[string]bool
	service   string // gRPC service; "" matches any request
	method    string // gRPC method, or "*" for the whole service
	websocket bool
	cost      int64
}

// NewCosts compiles rules, which config validation has checked.
func NewCosts(rules []config.QuotaCost) *Costs {
	c := &Costs{byRoute: map[string][]costRule{}}
	for _, r := range rules {
		cr := costRule{websocket: r.WebSocket, cost: r.Cost}
		if len(r.Methods) > 0 {
			cr.methods = map[string]bool{}
			for _, m := range r.Methods {
				cr.methods[m] = true
			}
		}
		if r.GRPCMethod != "" {
			cr.service, cr.method, _ = strings.Cut(strings.TrimPrefix(r.GRPCMethod, "/"), "/")
		}
		c.byRoute[r.Route] = append(c.byRoute[r.Route], cr)
	}
	return c
}

// For returns what req costs: the cost of the first rule for its route
// that matches it, or 1 when none does. A rule matches a request when
// each of its conditions does: its methods, its gRPC method (only gRPC
// calls), and websocket (only handshakes). A rule with none matches
// every request on its route, handshakes and gRPC calls included.
func (c *Costs) For(req Request) int64 {
	if c != nil {
		for _, r := range c.byRoute[req.Route] {
			if r.matches(req) {
				return r.cost
			}
		}
	}
	return 1
}

func (r costRule) matches(req Request) bool {
	if r.methods != nil && !r.methods[req.Method] {
		return false
	}
	if r.websocket && !req.WebSocket {
		return false
	}
	if r.service != "" {
		svc, method, ok := strings.Cut(strings.TrimPrefix(req.GRPCMethod, "/"), "/")
		if !ok || svc != r.service || (r.method != "*" && method != r.method) {
			return false
		}
	}
	return true
}
