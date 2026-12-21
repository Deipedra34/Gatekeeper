// Package kubernetes is Gatekeeper's Kubernetes service discovery: it
// watches a Service's EndpointSlices and feeds their endpoints to a
// backend group.
//
// It lives in a package of its own because it needs client-go, which
// is large. The gateway binary links it only when built with
// "-tags kubernetes" (see cmd/gatekeeper); without the tag, a config
// that uses kubernetes discovery is refused at startup with a message
// saying so, and the binary carries none of client-go.
//
// The gateway's service account needs get, list, and watch on
// endpointslices (API group discovery.k8s.io) in the Service's
// namespace; see examples/kubernetes.
package kubernetes

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"gatekeeper/internal/config"
	"gatekeeper/internal/discovery"
)

func init() { discovery.Register(config.DiscoveryKubernetes, New) }

// source discovers a group's instances in a Service's EndpointSlices.
type source struct {
	client k8s.Interface
	cfg    config.KubernetesDiscovery
	retry  time.Duration
	env    discovery.Env

	// reconnects counts watches that dropped and were started again.
	reconnects atomic.Int64
	// backoffBase and backoffMax bound the wait before reconnecting.
	backoffBase, backoffMax time.Duration
}

// Default reconnect backoff: doubling from half a second to 30s.
const (
	defaultBackoffBase = 500 * time.Millisecond
	defaultBackoffMax  = 30 * time.Second
	// stableWatch is how long a watch must last for the next drop to
	// count as a first one again.
	stableWatch = time.Minute
)

// backoff returns the wait before reconnect attempt n (0-based): base,
// doubling each time up to max, with up to 20% jitter so many gateways
// don't reconnect in step.
func backoff(n int, base, maxWait time.Duration) time.Duration {
	d := base
	for i := 0; i < n && d < maxWait; i++ {
		d *= 2
	}
	d = min(d, maxWait)
	return d - time.Duration(rand.Int64N(int64(d)/5+1))
}

// New builds the Kubernetes source cfg describes, connecting with the
// kubeconfig it names, or the in-cluster config (the pod's service
// account) when it names none.
func New(cfg *config.DiscoveryConfig, env discovery.Env) (discovery.Source, error) {
	var (
		rc  *rest.Config
		err error
	)
	if cfg.Kubernetes.Kubeconfig != "" {
		rc, err = clientcmd.BuildConfigFromFlags("", cfg.Kubernetes.Kubeconfig)
	} else {
		rc, err = rest.InClusterConfig()
	}
	if err != nil {
		return nil, fmt.Errorf("kubernetes: loading the client config: %w", err)
	}
	client, err := k8s.NewForConfig(rc)
	if err != nil {
		return nil, fmt.Errorf("kubernetes: building the client: %w", err)
	}
	return NewWithClient(client, cfg, env), nil
}

// NewWithClient builds the source over client (tests pass a fake one).
func NewWithClient(client k8s.Interface, cfg *config.DiscoveryConfig, env discovery.Env) discovery.Source {
	return &source{
		client: client, cfg: *cfg.Kubernetes, retry: cfg.RefreshInterval.Duration, env: env.WithDefaults(),
		backoffBase: defaultBackoffBase, backoffMax: defaultBackoffMax,
	}
}

// selector picks the Service's EndpointSlices.
func (s *source) selector() string {
	return discoveryv1.LabelServiceName + "=" + s.cfg.Service
}

// Run lists the Service's EndpointSlices, then watches them, passing the
// group the endpoints after every change. When the watch drops (the API
// server restarts, a timeout, 410 Gone) it waits a backoff, lists again,
// and watches from there; the group keeps its backends meanwhile.
func (s *source) Run(ctx context.Context, refresh <-chan struct{}, emit func(discovery.Update)) {
	attempt := 0
	for ctx.Err() == nil {
		slices, rv, err := s.list(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			emit(discovery.Update{Err: err})
			if !sleep(ctx, s.retry, refresh) {
				return
			}
			continue
		}
		emit(discovery.Update{Instances: s.instances(slices)})
		started := time.Now()
		if s.watch(ctx, refresh, slices, rv, emit) || ctx.Err() != nil {
			attempt = 0
			continue // a forced refresh: list again at once
		}
		if time.Since(started) > stableWatch {
			attempt = 0
		}
		s.reconnects.Add(1)
		s.env.Observer.Reconnected(s.env.Group, config.DiscoveryKubernetes)
		s.env.Logger.Printf("discovery: group %s: the EndpointSlice watch of %s/%s dropped; reconnecting",
			s.env.Group, s.cfg.Namespace, s.cfg.Service)
		if !sleep(ctx, backoff(attempt, s.backoffBase, s.backoffMax), refresh) {
			return
		}
		attempt++
	}
}

// list returns the Service's EndpointSlices by name, and the resource
// version to watch from.
func (s *source) list(ctx context.Context) (map[string]*discoveryv1.EndpointSlice, string, error) {
	list, err := s.client.DiscoveryV1().EndpointSlices(s.cfg.Namespace).List(ctx, metav1.ListOptions{LabelSelector: s.selector()})
	if err != nil {
		return nil, "", fmt.Errorf("kubernetes: listing EndpointSlices of %s/%s: %w", s.cfg.Namespace, s.cfg.Service, err)
	}
	out := make(map[string]*discoveryv1.EndpointSlice, len(list.Items))
	for i := range list.Items {
		out[list.Items[i].Name] = &list.Items[i]
	}
	return out, list.ResourceVersion, nil
}

// watch follows changes to slices from resource version rv until the
// watch ends, ctx ends, or a refresh asks for a fresh list. It reports
// whether a refresh ended it.
func (s *source) watch(ctx context.Context, refresh <-chan struct{}, slices map[string]*discoveryv1.EndpointSlice, rv string, emit func(discovery.Update)) bool {
	w, err := s.client.DiscoveryV1().EndpointSlices(s.cfg.Namespace).Watch(ctx, metav1.ListOptions{
		LabelSelector: s.selector(), ResourceVersion: rv, AllowWatchBookmarks: true,
	})
	if err != nil {
		return false
	}
	defer w.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-refresh:
			return true
		case ev, ok := <-w.ResultChan():
			if !ok {
				return false
			}
			switch ev.Type {
			case watch.Added, watch.Modified:
				if slice, ok := ev.Object.(*discoveryv1.EndpointSlice); ok {
					slices[slice.Name] = slice
				}
			case watch.Deleted:
				if slice, ok := ev.Object.(*discoveryv1.EndpointSlice); ok {
					delete(slices, slice.Name)
				}
			case watch.Bookmark:
				continue
			default: // watch.Error, e.g. 410 Gone: list again
				return false
			}
			emit(discovery.Update{Instances: s.instances(slices)})
		}
	}
}

// instances returns an instance per address of each ready endpoint of
// slices, on the configured port.
func (s *source) instances(slices map[string]*discoveryv1.EndpointSlice) []discovery.Instance {
	var out []discovery.Instance
	for _, slice := range slices {
		if slice.AddressType == discoveryv1.AddressTypeFQDN {
			continue // only addresses can be checked against allowed ranges
		}
		port, ok := s.port(slice)
		if !ok {
			continue
		}
		for _, ep := range slice.Endpoints {
			if !ready(ep) {
				continue
			}
			meta := map[string]string{"endpointslice": slice.Name}
			if ep.TargetRef != nil && ep.TargetRef.Kind == "Pod" {
				meta["pod"] = ep.TargetRef.Name
			}
			if ep.Zone != nil {
				meta["zone"] = *ep.Zone
			}
			for _, addr := range ep.Addresses {
				out = append(out, discovery.Instance{
					Address: net.JoinHostPort(addr, strconv.Itoa(int(port))), Weight: 1, Metadata: meta,
				})
			}
		}
	}
	return out
}

// ready reports whether ep should get traffic: it's ready, and not
// terminating. An endpoint whose pod is shutting down leaves the group at
// once, and the load balancer drains it: requests in flight finish, new
// ones go elsewhere. A missing ready condition means ready, as the
// EndpointSlice API defines it.
func ready(ep discoveryv1.Endpoint) bool {
	c := ep.Conditions
	if c.Terminating != nil && *c.Terminating {
		return false
	}
	return c.Ready == nil || *c.Ready
}

// port returns the slice's port named port_name, or its only port when
// no name is configured.
func (s *source) port(slice *discoveryv1.EndpointSlice) (int32, bool) {
	for _, p := range slice.Ports {
		if p.Port == nil {
			continue
		}
		name := ""
		if p.Name != nil {
			name = *p.Name
		}
		if name == s.cfg.PortName || (s.cfg.PortName == "" && len(slice.Ports) == 1) {
			return *p.Port, true
		}
	}
	return 0, false
}

// sleep waits for d, a forced refresh, or ctx's end, and reports whether
// ctx is still live.
func sleep(ctx context.Context, d time.Duration, refresh <-chan struct{}) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
	case <-refresh:
	}
	return ctx.Err() == nil
}
