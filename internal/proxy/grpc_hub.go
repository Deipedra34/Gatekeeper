package proxy

import (
	"context"
	"errors"
	"sync"
	"time"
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
	// methods holds, per route, the service and method label pairs
	// metrics have used so far (see metricLabels).
	methods map[string]map[[2]string]bool
	// closed is set once Shutdown has ended the calls still open: new
	// ones are refused from then on.
	closed bool
}

// NewGRPCHub creates an empty hub.
func NewGRPCHub() *GRPCHub {
	return &GRPCHub{perRoute: map[string]int{}, perClient: map[string]int{}, calls: map[*grpcCall]struct{}{},
		methods: map[string]map[[2]string]bool{}}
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
	errShuttingDown  = errors.New("gateway is shutting down")
)

// admit counts c in flight on its route for client, unless that would
// go over maxRoute calls on the route or maxClient for the client (0 is
// no limit). release undoes it.
func (h *GRPCHub) admit(c *grpcCall, route, client string, maxRoute, maxClient int) (release func(), err error) {
	clientKey := route + "\x00" + client
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.closed:
		return nil, errShuttingDown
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

// Shutdown drains the gRPC calls in flight: it lets them run for up to
// drain — the server has already sent every HTTP/2 connection a GOAWAY,
// so no new ones arrive and clients are moving elsewhere — then ends the
// ones still open with UNAVAILABLE ("gateway is shutting down"), sent as
// trailers so each stream closes cleanly, and refuses any that start
// after that. It returns once no call is left, or with ctx's error if
// ctx is done first.
func (h *GRPCHub) Shutdown(ctx context.Context, drain time.Duration) error {
	deadline := time.NewTimer(drain)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	ended := false
	for h.Active() > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			h.endAll()
			ended = true
		case <-tick.C:
		}
	}
	if !ended {
		h.mu.Lock()
		h.closed = true
		h.mu.Unlock()
	}
	return nil
}

// endAll ends every call in flight with errShuttingDown and refuses new
// ones.
func (h *GRPCHub) endAll() {
	h.mu.Lock()
	h.closed = true
	calls := make([]*grpcCall, 0, len(h.calls))
	for c := range h.calls {
		calls = append(calls, c)
	}
	h.mu.Unlock()
	for _, c := range calls {
		c.cancel(errShuttingDown)
	}
}

// MaxMethodLabels is how many distinct service and method pairs a route
// reports in metrics. Clients choose the method a call names, so without
// a bound they could create series at will; calls past it are reported
// with service and method "_other".
const MaxMethodLabels = 200

// otherLabel replaces service and method names past MaxMethodLabels.
const otherLabel = "_other"

// metricLabels returns the service and method labels a call to service
// and method on route is reported under.
func (h *GRPCHub) metricLabels(route, service, method string) (string, string) {
	key := [2]string{service, method}
	h.mu.Lock()
	defer h.mu.Unlock()
	seen := h.methods[route]
	if seen == nil {
		seen = map[[2]string]bool{}
		h.methods[route] = seen
	}
	if seen[key] {
		return service, method
	}
	if len(seen) >= MaxMethodLabels {
		return otherLabel, otherLabel
	}
	seen[key] = true
	return service, method
}
