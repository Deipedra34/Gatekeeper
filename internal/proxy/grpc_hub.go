package proxy

import (
	"errors"
	"sync"
)

// GRPCHub tracks the gRPC calls in flight on every gRPC route, for the
// routes' concurrency limits. The gateway keeps one across config
// reloads, so calls started under one config keep counting toward their
// route's limits under the next.
type GRPCHub struct {
	mu        sync.Mutex
	perRoute  map[string]int
	perClient map[string]int
	calls     map[*grpcCall]struct{}
}

// NewGRPCHub creates an empty hub.
func NewGRPCHub() *GRPCHub {
	return &GRPCHub{perRoute: map[string]int{}, perClient: map[string]int{}, calls: map[*grpcCall]struct{}{}}
}

// WithGRPCHub makes the router track its gRPC calls in hub instead of a
// private one.
func WithGRPCHub(hub *GRPCHub) Option {
	return func(r *Router) { r.grpcHub = hub }
}

// Why a call couldn't be admitted.
var (
	errStreamsRoute  = errors.New("too many concurrent streams on this route")
	errStreamsClient = errors.New("too many concurrent streams for this client")
)

// admit counts c in flight on its route for client, unless that would
// go over maxRoute calls on the route or maxClient for the client (0 is
// no limit). release undoes it.
func (h *GRPCHub) admit(c *grpcCall, route, client string, maxRoute, maxClient int) (release func(), err error) {
	clientKey := route + "\x00" + client
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case maxRoute > 0 && h.perRoute[route] >= maxRoute:
		return nil, errStreamsRoute
	case maxClient > 0 && h.perClient[clientKey] >= maxClient:
		return nil, errStreamsClient
	}
	h.perRoute[route]++
	h.perClient[clientKey]++
	h.calls[c] = struct{}{}
	var once sync.Once
	return func() {
		once.Do(func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.perRoute[route]--; h.perRoute[route] <= 0 {
				delete(h.perRoute, route)
			}
			if h.perClient[clientKey]--; h.perClient[clientKey] <= 0 {
				delete(h.perClient, clientKey)
			}
			delete(h.calls, c)
		})
	}, nil
}

// Active returns the number of gRPC calls in flight.
func (h *GRPCHub) Active() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.calls)
}
