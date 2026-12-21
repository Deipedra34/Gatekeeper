# 17. Service discovery: background sources, diffed swaps, slow start, and refusing empty results

## Status

Accepted

## Context

Routes listed their backends in the config file, so scaling a service up
or down meant editing the config and reloading. Backends that come and
go (autoscaled VMs, containers behind Docker's DNS, Consul services,
Kubernetes pods) need the gateway to follow a registry. A gateway that
does this has to settle five things:

1. **Where lookups happen.** A registry can be slow or down, and that
   must never become request latency.
2. **How a new set takes effect.** New instances must not get a full
   share of traffic while their caches are cold. Removed ones must not
   drop requests in flight. Unchanged ones must keep their health and
   circuit breaker state.
3. **What a failure or an empty answer means.** A registry outage, an
   NXDOMAIN during a DNS change, or a watch that briefly sees no
   endpoints must not take a healthy route down.
4. **What discovered data is trusted to point at.** Addresses now come
   from outside the config file.
5. **What it costs routes that don't use it,** and the binary for
   operators who never run on Kubernetes.

## Decision

### Sources run in the background and publish whole sets

Each backend group that uses discovery (a route's backends, a traffic
split variant's, or a mirror's shadows) gets a `discovery.Group` with
one source goroutine. A source only reports results: DNS looks up again
when the answer's TTL (bounded by `min_ttl` and `max_ttl`) runs out, a
file is watched with fsnotify and polled where that isn't available,
Consul uses blocking queries, and Kubernetes lists and then watches
EndpointSlices. The group applies its rules and publishes each new state
to the pools that use it, which swap their backend list with one atomic
pointer store. `Pool.Pick` reads one snapshot of that list, so a request
sees the old set or the new one, never a mix, and never waits on a
lookup. A route without a `discovery` section has no group and no
goroutine, and its pool is built exactly as before. The benchmark in
`internal/proxy/discovery_test.go` shows the request path doing the same
work and allocations either way.

The DNS source talks to nameservers itself (with `miekg/dns`) rather
than through Go's resolver, because the resolver hides record TTLs and
doesn't tell NXDOMAIN from SERVFAIL, and the failure rules below depend
on both.

### Diff, ramp up, drain

Each new set is compared with the current one. An instance that's still
there keeps its `lb.Backend`, and with it its health, circuit breaker,
in-flight count, and metrics series. A changed weight is applied in
place. A new instance gets a new backend through the router's backend
set, so it gets health checks, a breaker, and metrics like a configured
one. If it appears while the config is live, it gets a slow start:
`Pick` keeps a ramping backend as a candidate with a probability equal
to how far through `slow_start` it is, rising linearly from 0 to 1. This
works the same for every balancing strategy, and if every candidate is
ramping, all of them are kept, so a pool never starves. An instance that
disappears is drained the way a reload drains a removed backend: no new
requests, and `drain_timeout` for the ones in flight before they're
cancelled.

Reloads go through the same path. A `discovery.Manager` outlives the
routers. Building a new router prepares a generation of groups,
reusing every running group whose name and settings are unchanged, so
its watcher, instances, and backends carry over. Only changed groups get
new watchers, and their first results are awaited for a few seconds so
the new router starts with backends. Activating the router makes the
generation live and stops the groups it no longer uses. Discarding it
after a failed reload stops only what it started. Shutdown stops every
watcher and waits for it.

### Failures keep the last known good set; empty results are refused

A failed lookup never changes the instances. The group keeps serving the
last known good set, and with `fallback_to_static` the static `backends`
join it while the failures last. Before the first success, the static
backends serve alone.

An empty result is treated as suspect rather than as truth. That covers
no records, no passing instances, no ready endpoints, an empty file, or
a result whose every address was refused. The gateway keeps the current
set and counts the refusal, unless the operator opted in with
`allow_empty: true`. Most of the time an empty answer is an outage, a
half-finished deploy, or a misconfiguration upstream, and emptying the
route would turn it into a full outage of the gateway too. An operator
who really wants a route to drain to nothing when its service is scaled
to zero can say so. DNS failures expire after `stale_ttl`, measured from
the first failure. An expired failure is handled like an empty result:
with `allow_empty` the route empties, otherwise the last answer stays.
This way a name that has really been deleted doesn't stay in use forever
where the operator allowed it to go.

A file that doesn't parse or has any invalid entry is refused as a
whole. Applying the valid half of a half-written file would be worse
than keeping the previous one. Writes are debounced so a file written in
several steps is read once.

### Discovered addresses are checked, not trusted

Every discovered address must be an IP and port. Hostnames are refused,
since they couldn't be checked and could change afterwards. SRV targets
are resolved by the gateway, which checks the addresses it gets back.
Loopback, link-local (with `169.254.169.254`), other cloud metadata
endpoints, and multicast and broadcast ranges are refused unless an
`allowed_cidrs` range explicitly covers them. When `allowed_cidrs` is
set, nothing outside it is used. Otherwise a compromised registry,
poisoned DNS, or a careless file entry could make the gateway forward
client requests, credentials included, to itself, the host, or a
metadata service. `max_instances` bounds what a registry can make the
gateway allocate. The Consul ACL token is read from an environment
variable or a file only. A `token` field in the config is refused, and
the token never appears in logs or errors.

### Kubernetes behind a build tag

Kubernetes discovery needs client-go, which takes the binary from about
500 to about 840 packages. It lives in its own package
(`internal/discovery/kubernetes`) that registers itself with the
discovery registry, and `cmd/gatekeeper` links it only with
`-tags kubernetes`. The default binary carries none of client-go. A
config with `type: kubernetes` is refused at startup with a message
naming the tag, rather than failing later or silently serving nothing.

## Consequences

- Routes, split variants, and mirrors can follow DNS, a file, Consul, or
  Kubernetes, and discovered backends behave like configured ones:
  balancing, health checks, breakers, admin actions, and metrics.
- No request waits on a registry, and static routes are unchanged: no
  group, no goroutine, the same request path.
- A registry outage or an empty answer degrades to the last known good
  set instead of an outage. The cost is that a service that is really
  gone stays in rotation (failing health checks) until `allow_empty` or
  a config change says otherwise. That default is deliberate and
  documented.
- New instances warm up under `slow_start`, and removed ones drain. A
  reload recreates only the watchers whose settings changed.
- Discovered addresses can't reach loopback, link-local, or metadata
  addresses without an explicit `allowed_cidrs` entry. Operators running
  backends on loopback (tests, sidecars) must allow it.
- Kubernetes users build with `-tags kubernetes` (or the Dockerfile's
  `BUILD_TAGS` argument). Everyone else's binary stays small.
- Each source keeps a goroutine, and Consul and Kubernetes keep one
  long-lived connection, per group. Operators see each group's state in
  `GET /admin/v1/discovery`, can force a lookup with `POST
  /admin/v1/discovery/{group}/refresh`, and get per-group metrics and a
  Grafana row.
