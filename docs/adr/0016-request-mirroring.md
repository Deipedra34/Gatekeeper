# 16. Request mirroring: fire-and-forget after the response, credentials stripped by default

## Status

Accepted

## Context

Shadowing a share of live traffic to a new version of a backend is the
cheapest way to find out whether it behaves like the old one before any
client depends on it. A gateway that mirrors requests has to settle four
things:

1. **How a copy is sent** so that a slow, failing, or missing shadow
   backend can never make a client wait, fail, or lose its request.
2. **When the copy is taken and sent**, relative to the request body,
   transforms, retries, the cache, and the client's response.
3. **What the copy carries**: the client's credentials and side effects
   are not the shadow's to have by default.
4. **How the comparison and its records stay bounded and safe** to show
   to operators.

## Decision

### Fire-and-forget, from a bounded pool, after the client's response

Each mirroring route has a worker pool of `max_concurrent` goroutines and
a queue of `queue_size` copies. The router hands a copy to the queue with
a non-blocking send once the primary response has been written. When the
queue is full the copy is **dropped and counted**
(`gatekeeper_mirror_dropped_total{reason="queue_full"}`): never waited
for, never retried. Each copy runs under its own `timeout` on a context
derived from the gateway's lifetime, never from the client's request, so
a client going away doesn't cancel its copy and a stuck shadow can hold
at most `max_concurrent` goroutines. Panics in a copy are recovered in
the worker and counted.

Shadow backends get their own transports, load balancer, and circuit
breaker. They are in no backend set: no active or passive health checks,
no backend metrics, and nothing they do reaches the primary's breakers.
An `auto_disable` guard pauses a route's mirroring for a cooldown when
the shadows' error rate or the queue's drop rate crosses a threshold, so
a broken shadow costs one log line and a gauge, not a flood of drops.

Sending the copy only after the primary response is done is what makes
comparison possible (the primary's response is already captured), and it
keeps the copy off the client's critical path entirely. The price is that
the shadow sees each request a few milliseconds after the primary, which
is irrelevant for shadow testing.

Shutdown drains: `ShutdownMirrors` stops the queues taking copies, lets
the workers finish within the shutdown deadline, then cancels what's left.
A reload that changes a route's mirror settings retires the old pool the
same way in the background, so copies in flight finish; unchanged settings
keep the pool, guard, breakers, and diff buffer.

### The copy is the request as forwarded, and only one that reached a backend

The retry transport already buffers the request body to replay it on
retries. The mirror reuses that buffer, so the primary body is read once,
never re-read or delayed, and the copy is exactly what the primary got:
after transforms, decompression, and the traffic split. Bodies over
`max_body_bytes`, including streamed ones of unknown length, are not
mirrored.

A request is mirrored only if an attempt really went to a primary
backend. Requests rejected by auth, access control, validation, or the
rate limiter never reach the router's proxy step; cache hits, requests
failed fast by an open circuit, and requests answered by an injected
fault never reach a backend. None of them is mirrored, and copies never
pass through the middleware, so they use no rate-limit tokens and never
touch the cache. WebSocket upgrades, gRPC calls, health checks, the
metrics path, and requests already carrying `X-Gatekeeper-Mirror` (two
gateways shadowing each other) are never mirrored. The admin API has its
own listener and never reaches the router.

### Safe methods and no credentials, unless explicitly asked for

Only GET, HEAD, and OPTIONS are mirrored by default. Mirroring POST, PUT,
PATCH, or DELETE replays the side effect on the shadow, so it needs
`allow_unsafe_methods: true`, and the gateway logs a WARNING naming the
methods and shadows at every start and reload.

`Authorization`, `Proxy-Authorization`, cookies, API key headers
(including the configured one), and other headers that look like
credentials or tokens are stripped from copies unless
`forward_credentials: true`, which also logs a warning. A shadow is
often a build under test with weaker logging hygiene, and a credential
that never reaches it can't leak from it. `exclude_headers` removes more.
Every copy carries `X-Gatekeeper-Mirror: true` and a random
`X-Gatekeeper-Mirror-Id`, so a shadow can skip side effects and its logs
can be matched to the comparison records.

### Comparison: bounded, redacted, rate limited

With `compare` on, the shadow's status, selected headers, and body (byte
for byte or as JSON with `ignore_fields`), and the latency difference,
are compared with the primary's. Bodies are captured up to
`compare.max_body_bytes` while they stream to the client; larger ones
are not compared (counted as skipped) rather than buffered. Mismatches go
to a ring buffer of `diff_buffer_size` records served at
`GET /admin/v1/mirror/{route}/diffs` and to a rate-limited log line. A
record holds no bodies (only their size and a truncated SHA-256), no
query strings, no long opaque path segments, and no values of credential
or cookie headers. Mismatch reasons are a fixed set, so metric labels
stay bounded.

## Consequences

- A client can't tell whether its request was mirrored: no added latency
  beyond a non-blocking queue send (see the benchmark in the README), no
  shared failure modes.
- Mirroring is lossy by design: under load, or with a slow shadow, copies
  are dropped and counted rather than slowing anything down. Results are
  a sample, never a replay log.
- Shadows of state-changing endpoints need care that the gateway can't
  supply: an isolated datastore, or skipping side effects when
  `X-Gatekeeper-Mirror` is set.
- A shadow that needs the client's identity has to opt in with
  `forward_credentials: true` and accept that risk.
