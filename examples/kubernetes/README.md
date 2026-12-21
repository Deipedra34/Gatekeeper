# Kubernetes service discovery example

Gatekeeper reads a Service's EndpointSlices and balances over its ready
pods itself. It does not send traffic to the Service's virtual IP, so
every pod gets its own health checks, circuit breaker and metrics.

| File | What it is |
| --- | --- |
| `namespace.yaml` | The `gatekeeper-demo` namespace |
| `backend.yaml` | The mock backend: a Deployment of 3 replicas and a Service with a port named `http` |
| `rbac.yaml` | ServiceAccount, Role and RoleBinding: get, list and watch on `endpointslices` in the namespace |
| `gatekeeper.yaml` | Gatekeeper's config (ConfigMap), Deployment and Service |

## Build

Kubernetes discovery is compiled in only with the `kubernetes` build tag.
This keeps client-go and its dependencies out of the default binary.
A binary built without the tag refuses a config with
`type: kubernetes` and says to rebuild:

```sh
go build -tags kubernetes ./cmd/gatekeeper
docker build --build-arg BUILD_TAGS=kubernetes -t gatekeeper:k8s .
```

## Run it on kind

```sh
kind create cluster
docker build -t gatekeeper-mock-backend:dev mockbackend
docker build --build-arg BUILD_TAGS=kubernetes -t gatekeeper:k8s .
kind load docker-image gatekeeper-mock-backend:dev gatekeeper:k8s

kubectl apply -f examples/kubernetes/namespace.yaml
kubectl apply -f examples/kubernetes/

kubectl -n gatekeeper-demo port-forward svc/gatekeeper 8080 &
for i in $(seq 6); do
  curl -s localhost:8080/api/hi -H "X-API-Key: demo-key" | jq -r .instance
done

kubectl -n gatekeeper-demo scale deploy/mock-backend --replicas=5
curl -s localhost:8080/metrics | grep gatekeeper_discovery_instances
```

## RBAC

Discovery needs only `get`, `list` and `watch` on
`endpointslices.discovery.k8s.io`, in the namespace of each Service it
discovers. `rbac.yaml` grants exactly that through a namespaced Role.
For Services in other namespaces, add a Role and RoleBinding in each
one. Use a ClusterRole only if Gatekeeper really discovers Services
cluster-wide.

Outside a cluster, set `kubeconfig:` in the discovery block. The
credentials of its current context are used.

## What Gatekeeper does with the endpoints

| Endpoint state | Gatekeeper |
| --- | --- |
| `ready: true` | Serves it. A new pod ramps up over `slow_start`. |
| `ready: false` (failing its readiness probe, starting) | Removes it. Requests already in flight finish within `drain_timeout`. |
| `terminating: true` | Removes it at once, the same way, even while the pod still reports ready. |
| Watch dropped (API server restart, timeout, 410 Gone) | Keeps the current pods, reconnects with backoff (0.5s doubling to 30s, with jitter), lists again and resumes watching. Counted in `gatekeeper_discovery_watch_reconnects_total`. |
| Every endpoint gone | Refuses the empty set and keeps the current pods, unless `allow_empty: true`. |
