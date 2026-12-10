package proxy

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"gatekeeper/internal/config"
	"gatekeeper/internal/fault"
	"gatekeeper/internal/grpcwire"
)

// grpcSettings is a gRPC route's configuration, compiled.
type grpcSettings struct {
	match []config.GRPCMatch

	maxMessageBytes     int64
	timeout             time.Duration
	maxStreamDuration   time.Duration
	idleTimeout         time.Duration
	maxStreams          int
	maxStreamsPerClient int
	messageRate         *config.MessageRate
	allowReflection     bool

	// methods and services hold the per-method overrides, by method path
	// and by service name.
	methods  map[string]*grpcMethod
	services map[string]*grpcMethod
}

// grpcMethod is one grpc.methods entry, compiled.
type grpcMethod struct {
	selector    string
	timeout     time.Duration
	rateLimit   *config.TierLimit
	retry       bool
	maxMessage  int64
	messageRate *config.MessageRate
}

// newGRPCSettings compiles rt's grpc section; nil if it isn't a gRPC
// route.
func newGRPCSettings(rt config.Route) *grpcSettings {
	if !rt.GRPCEnabled() {
		return nil
	}
	g := rt.GRPC
	s := &grpcSettings{
		match:               g.Match,
		maxMessageBytes:     int64(g.EffectiveMaxMessageBytes()),
		timeout:             g.Timeout.Duration,
		maxStreamDuration:   g.EffectiveMaxStreamDuration(),
		idleTimeout:         g.EffectiveStreamIdleTimeout(),
		maxStreams:          g.MaxConcurrentStreams,
		maxStreamsPerClient: g.MaxConcurrentStreamsPerClient,
		messageRate:         g.StreamMessageRate,
		allowReflection:     g.AllowReflection,
		methods:             map[string]*grpcMethod{},
		services:            map[string]*grpcMethod{},
	}
	for _, m := range g.Methods {
		cm := &grpcMethod{
			selector:    m.Selector(),
			timeout:     m.Timeout.Duration,
			rateLimit:   m.RateLimit,
			retry:       m.RetryOnUnavailable,
			maxMessage:  int64(m.MaxMessageBytes),
			messageRate: m.StreamMessageRate,
		}
		if m.Method != "" {
			s.methods[m.Method] = cm
		} else {
			s.services[m.Service] = cm
		}
	}
	return s
}

// override returns the grpc.methods entry for the call to path: the
// method's own, else its service's, else nil.
func (s *grpcSettings) override(path string) *grpcMethod {
	if m, ok := s.methods[path]; ok {
		return m
	}
	if svc, _, ok := splitMethod(path); ok {
		return s.services[svc]
	}
	return nil
}

// splitMethod splits a gRPC request path, "/pkg.Service/Method", into
// its service and method names.
func splitMethod(path string) (service, method string, ok bool) {
	return grpcwire.SplitMethod(path)
}

// Reflection services, v1 and the older v1alpha clients still use.
const (
	reflectionServiceV1      = "grpc.reflection.v1.ServerReflection"
	reflectionServiceV1Alpha = "grpc.reflection.v1alpha.ServerReflection"
)

func isReflection(service string) bool {
	return service == reflectionServiceV1 || service == reflectionServiceV1Alpha
}

// Match rule ranks: an exact method beats a service, which beats any
// prefix; among prefixes the longest wins.
const (
	rankPrefix  = 1 << 32
	rankService = 2 << 32
	rankMethod  = 3 << 32
)

// matchGRPC picks the gRPC route for a gRPC call by its match rules; nil
// if no rule matches. Routes with a host only match calls to that host.
// A reflection call no rule names goes to the first route allowing
// reflection.
func (r *Router) matchGRPC(req *http.Request) *route {
	path := req.URL.Path
	service, _, ok := splitMethod(path)
	if !ok {
		return nil
	}
	var best *route
	bestRank := int64(0)
	for i := range r.routes {
		rt := &r.routes[i]
		if rt.grpc == nil || (rt.host != "" && rt.host != req.Host) {
			continue
		}
		for _, m := range rt.grpc.match {
			var rank int64
			switch {
			case m.Method != "":
				if m.Method == path {
					rank = rankMethod
				}
			case m.Service != "":
				if m.Service == service {
					rank = rankService
				}
			case strings.HasPrefix(path, m.Prefix):
				rank = rankPrefix + int64(len(m.Prefix))
			}
			if rank > bestRank {
				best, bestRank = rt, rank
			}
		}
	}
	if best != nil || !isReflection(service) {
		return best
	}
	for i := range r.routes {
		rt := &r.routes[i]
		if rt.grpc != nil && rt.grpc.allowReflection && len(rt.grpc.match) > 0 && (rt.host == "" || rt.host == req.Host) {
			return rt
		}
	}
	return nil
}

// GRPCCallFor reports whether req is a gRPC call the gateway answers as
// gRPC, using the same matching rules as ServeHTTP: one headed for a gRPC
// route, or one no route matches. A gRPC call matched by a route without
// a grpc section is proxied as before, errors included.
func (r *Router) GRPCCallFor(req *http.Request) bool {
	if !r.isGRPCCall(req) {
		return false
	}
	rt := r.match(req)
	return rt == nil || rt.grpc != nil
}

// GRPCMetricLabels returns the route, service, and method labels a gRPC
// call on req is reported under: its route's label ("unmatched" without
// one) and its service and method names, bounded per route (see
// MaxMethodLabels).
func (r *Router) GRPCMetricLabels(req *http.Request) (route, service, method string) {
	route = "unmatched"
	if rt := r.match(req); rt != nil {
		route = rt.label
	}
	service, method, _ = grpcwire.SplitMethod(req.URL.Path)
	service, method = r.grpcHub.metricLabels(route, service, method)
	return route, service, method
}

// GRPCRateLimitFor returns the per-method rate limit that replaces the
// client's tier limit for req, if req is a gRPC call whose grpc.methods
// entry sets one: key names that entry ("<route> <method or service>"),
// so each entry gets buckets of its own.
func (r *Router) GRPCRateLimitFor(req *http.Request) (key string, limit config.TierLimit, ok bool) {
	if !r.isGRPCCall(req) {
		return "", config.TierLimit{}, false
	}
	rt := r.match(req)
	if rt == nil || rt.grpc == nil {
		return "", config.TierLimit{}, false
	}
	m := rt.grpc.override(req.URL.Path)
	if m == nil || m.rateLimit == nil {
		return "", config.TierLimit{}, false
	}
	return GRPCRateLimitKey(rt.label, m.selector), *m.rateLimit, true
}

// GRPCRateLimitKey names the per-method rate limit of the grpc.methods
// entry selector on route.
func GRPCRateLimitKey(route, selector string) string { return route + " " + selector }

// isGRPCCall reports whether req is a gRPC call, for routing: a gRPC
// request for a method path ("/pkg.Service/Method"). The metrics path
// and the usual health check paths never are, whatever the request
// looks like, so gRPC handling never reaches them.
func (r *Router) isGRPCCall(req *http.Request) bool {
	if !grpcwire.IsGRPC(req) {
		return false
	}
	path := req.URL.Path
	if (r.metricsPath != "" && path == r.metricsPath) || slices.Contains(fault.BuiltinExemptPaths, path) {
		return false
	}
	_, _, ok := splitMethod(path)
	return ok
}
