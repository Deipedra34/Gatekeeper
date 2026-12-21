package kubernetes

import (
	"bytes"
	"context"
	"log"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"gatekeeper/internal/config"
	"gatekeeper/internal/discovery"
)

func ptr[T any](v T) *T { return &v }

func endpoint(ip string, ready, terminating *bool, pod string) discoveryv1.Endpoint {
	return discoveryv1.Endpoint{
		Addresses:  []string{ip},
		Conditions: discoveryv1.EndpointConditions{Ready: ready, Terminating: terminating},
		TargetRef:  &corev1.ObjectReference{Kind: "Pod", Name: pod},
		Zone:       ptr("eu-1a"),
	}
}

func slice(name string, eps ...discoveryv1.Endpoint) *discoveryv1.EndpointSlice {
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "shop",
			Labels: map[string]string{discoveryv1.LabelServiceName: "api"},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports: []discoveryv1.EndpointPort{
			{Name: ptr("metrics"), Port: ptr(int32(9100))},
			{Name: ptr("http"), Port: ptr(int32(8080))},
		},
		Endpoints: eps,
	}
}

func testSource(client *fake.Clientset) *source {
	cfg := &config.DiscoveryConfig{
		Type: config.DiscoveryKubernetes, RefreshInterval: config.Duration{Duration: 20 * time.Millisecond},
		Kubernetes: &config.KubernetesDiscovery{Namespace: "shop", Service: "api", PortName: "http"},
	}
	s := NewWithClient(client, cfg, discovery.Env{Group: "/api", Logger: log.New(&bytes.Buffer{}, "", 0)}).(*source)
	s.backoffBase, s.backoffMax = time.Millisecond, 5*time.Millisecond
	return s
}

func addresses(insts []discovery.Instance) []string {
	out := make([]string, len(insts))
	for i, inst := range insts {
		out[i] = inst.Address
	}
	sort.Strings(out)
	return out
}

func TestInstances_OnlyReadyEndpointsOnTheNamedPort(t *testing.T) {
	s := testSource(fake.NewSimpleClientset())
	slices := map[string]*discoveryv1.EndpointSlice{
		"api-1": slice("api-1",
			endpoint("10.1.0.1", ptr(true), ptr(false), "api-a"),
			endpoint("10.1.0.2", ptr(false), ptr(false), "api-b"), // not ready
			endpoint("10.1.0.3", ptr(true), ptr(true), "api-c"),   // terminating, still ready
			endpoint("10.1.0.4", nil, nil, "api-d"),               // no conditions: ready
		),
		"api-fqdn": func() *discoveryv1.EndpointSlice {
			sl := slice("api-fqdn", endpoint("api.example.com", ptr(true), nil, "x"))
			sl.AddressType = discoveryv1.AddressTypeFQDN
			return sl
		}(),
	}
	insts := s.instances(slices)
	assert.Equal(t, []string{"10.1.0.1:8080", "10.1.0.4:8080"}, addresses(insts))
	for _, inst := range insts {
		assert.Equal(t, "api-1", inst.Metadata["endpointslice"])
		assert.Equal(t, "eu-1a", inst.Metadata["zone"])
		assert.NotEmpty(t, inst.Metadata["pod"])
	}

	// Without port_name, a slice's only port is used; a slice with
	// several ports and none named so contributes nothing.
	s.cfg.PortName = ""
	assert.Empty(t, s.instances(slices))
	single := slice("api-2", endpoint("10.1.0.9", ptr(true), nil, "api-z"))
	single.Ports = single.Ports[1:]
	assert.Equal(t, []string{"10.1.0.9:8080"}, addresses(s.instances(map[string]*discoveryv1.EndpointSlice{"api-2": single})))
}

func TestBackoff_DoublesUpToTheCapWithJitter(t *testing.T) {
	for n, want := range []time.Duration{100, 200, 400, 800, 1000, 1000} {
		d := backoff(n, 100*time.Millisecond, time.Second)
		w := want * time.Millisecond
		assert.LessOrEqual(t, d, w, n)
		assert.GreaterOrEqual(t, d, w-w/5, n)
	}
}

// watches hands out fake watchers the test controls, one per watch the
// source starts.
type watches struct {
	mu   sync.Mutex
	list []*watch.FakeWatcher
	next chan *watch.FakeWatcher
}

func installWatches(client *fake.Clientset) *watches {
	ws := &watches{next: make(chan *watch.FakeWatcher, 16)}
	client.PrependWatchReactor("endpointslices", func(k8stesting.Action) (bool, watch.Interface, error) {
		w := watch.NewFakeWithChanSize(8, false)
		ws.mu.Lock()
		ws.list = append(ws.list, w)
		ws.mu.Unlock()
		ws.next <- w
		return true, w, nil
	})
	return ws
}

func (ws *watches) await(t *testing.T) *watch.FakeWatcher {
	t.Helper()
	select {
	case w := <-ws.next:
		return w
	case <-time.After(3 * time.Second):
		t.Fatal("the source never started a watch")
		return nil
	}
}

// runSource runs s, sending what it emits to the returned channel.
func runSource(t *testing.T, s *source) (<-chan discovery.Update, chan struct{}, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	updates := make(chan discovery.Update, 64)
	refresh := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx, refresh, func(u discovery.Update) { updates <- u })
	}()
	return updates, refresh, func() {
		cancel()
		<-done
	}
}

func awaitUpdate(t *testing.T, updates <-chan discovery.Update) discovery.Update {
	t.Helper()
	select {
	case u := <-updates:
		return u
	case <-time.After(3 * time.Second):
		t.Fatal("no update")
		return discovery.Update{}
	}
}

func TestRun_ListsThenFollowsTheWatch(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	client := fake.NewSimpleClientset(
		slice("api-1", endpoint("10.1.0.1", ptr(true), nil, "a")),
		&discoveryv1.EndpointSlice{ // another Service's slice: ignored
			ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "shop", Labels: map[string]string{discoveryv1.LabelServiceName: "web"}},
			Endpoints:  []discoveryv1.Endpoint{endpoint("10.2.0.1", ptr(true), nil, "w")},
		},
	)
	ws := installWatches(client)
	s := testSource(client)
	updates, _, stop := runSource(t, s)
	defer stop()

	u := awaitUpdate(t, updates)
	require.NoError(t, u.Err)
	assert.Equal(t, []string{"10.1.0.1:8080"}, addresses(u.Instances))
	w := ws.await(t)

	// A pod becomes ready.
	w.Modify(slice("api-1", endpoint("10.1.0.1", ptr(true), nil, "a"), endpoint("10.1.0.2", ptr(true), nil, "b")))
	assert.Equal(t, []string{"10.1.0.1:8080", "10.1.0.2:8080"}, addresses(awaitUpdate(t, updates).Instances))

	// One starts terminating: it leaves at once.
	w.Modify(slice("api-1", endpoint("10.1.0.1", ptr(true), ptr(true), "a"), endpoint("10.1.0.2", ptr(true), nil, "b")))
	assert.Equal(t, []string{"10.1.0.2:8080"}, addresses(awaitUpdate(t, updates).Instances))

	// A second slice appears, then the first is deleted.
	w.Add(slice("api-2", endpoint("10.1.0.3", ptr(true), nil, "c")))
	assert.Equal(t, []string{"10.1.0.2:8080", "10.1.0.3:8080"}, addresses(awaitUpdate(t, updates).Instances))
	w.Delete(slice("api-1"))
	assert.Equal(t, []string{"10.1.0.3:8080"}, addresses(awaitUpdate(t, updates).Instances))

	// A pod that isn't ready yet isn't served.
	w.Modify(slice("api-2", endpoint("10.1.0.3", ptr(true), nil, "c"), endpoint("10.1.0.4", ptr(false), nil, "d")))
	assert.Equal(t, []string{"10.1.0.3:8080"}, addresses(awaitUpdate(t, updates).Instances))
}

type countingObserver struct {
	discovery.Observer
	mu         sync.Mutex
	reconnects int
}

func (o *countingObserver) Reconnected(group, source string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if group == "/api" && source == config.DiscoveryKubernetes {
		o.reconnects++
	}
}

func TestRun_ReconnectsWhenTheWatchDrops(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	client := fake.NewSimpleClientset(slice("api-1", endpoint("10.1.0.1", ptr(true), nil, "a")))
	ws := installWatches(client)
	s := testSource(client)
	obs := &countingObserver{Observer: discovery.Env{}.WithDefaults().Observer}
	s.env.Observer = obs
	updates, _, stop := runSource(t, s)
	defer stop()

	awaitUpdate(t, updates)
	w := ws.await(t)

	// The API server closes the watch (a restart, a timeout): the source
	// lists again and watches from there.
	w.Stop()
	u := awaitUpdate(t, updates)
	assert.Equal(t, []string{"10.1.0.1:8080"}, addresses(u.Instances), "relisted")
	w = ws.await(t)

	// 410 Gone arrives as an error event: the same.
	w.Error(&metav1.Status{Code: 410, Reason: metav1.StatusReasonExpired})
	awaitUpdate(t, updates)
	ws.await(t)

	assert.EqualValues(t, 2, s.reconnects.Load())
	obs.mu.Lock()
	assert.Equal(t, 2, obs.reconnects)
	obs.mu.Unlock()
}

func TestRun_ListErrorsAreReportedAndRetried(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	client := fake.NewSimpleClientset(slice("api-1", endpoint("10.1.0.1", ptr(true), nil, "a")))
	installWatches(client)
	var mu sync.Mutex
	failures := 2
	client.PrependReactor("list", "endpointslices", func(k8stesting.Action) (bool, runtime.Object, error) {
		mu.Lock()
		defer mu.Unlock()
		if failures > 0 {
			failures--
			return true, nil, apierrors.NewForbidden(discoveryv1.Resource("endpointslices"), "", nil)
		}
		return false, nil, nil
	})
	s := testSource(client)
	updates, _, stop := runSource(t, s)
	defer stop()

	u := awaitUpdate(t, updates)
	require.Error(t, u.Err, "e.g. missing RBAC")
	assert.Contains(t, u.Err.Error(), "listing EndpointSlices of shop/api")
	assert.False(t, u.Expired, "the group keeps its last known good set")
	awaitUpdate(t, updates)
	u = awaitUpdate(t, updates)
	require.NoError(t, u.Err)
	assert.Equal(t, []string{"10.1.0.1:8080"}, addresses(u.Instances))
}

func TestRun_RefreshListsAgain(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	client := fake.NewSimpleClientset(slice("api-1", endpoint("10.1.0.1", ptr(true), nil, "a")))
	ws := installWatches(client)
	s := testSource(client)
	updates, refresh, stop := runSource(t, s)
	defer stop()
	awaitUpdate(t, updates)
	ws.await(t)

	_, err := client.DiscoveryV1().EndpointSlices("shop").Update(context.Background(),
		slice("api-1", endpoint("10.1.0.5", ptr(true), nil, "e")), metav1.UpdateOptions{})
	require.NoError(t, err)
	refresh <- struct{}{}
	assert.Equal(t, []string{"10.1.0.5:8080"}, addresses(awaitUpdate(t, updates).Instances))
	assert.Zero(t, s.reconnects.Load(), "a forced refresh isn't a reconnect")
}

func TestNewWithClient_DefaultsItsEnvironment(t *testing.T) {
	s := NewWithClient(fake.NewSimpleClientset(), &config.DiscoveryConfig{
		Kubernetes: &config.KubernetesDiscovery{Namespace: "shop", Service: "api"},
	}, discovery.Env{}).(*source)
	assert.NotNil(t, s.env.Logger)
	assert.NotNil(t, s.env.Observer)
}

func TestNew_RefusesAMissingKubeconfig(t *testing.T) {
	_, err := New(&config.DiscoveryConfig{
		Kubernetes: &config.KubernetesDiscovery{Namespace: "shop", Service: "api", Kubeconfig: "/nonexistent/kubeconfig"},
	}, discovery.Env{})
	assert.ErrorContains(t, err, "loading the client config")
}
