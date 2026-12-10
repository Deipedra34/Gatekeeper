# 14. gRPC: a transparent, per-route relay with gateway errors as gRPC statuses

## Status

Accepted

## Context

Teams want to put gRPC services behind Gatekeeper and keep auth, rate
limiting, access control, load balancing, circuit breakers, traffic
splitting, fault injection, and tracing. Four decisions shape it:

1. **How much of gRPC the gateway understands**: whether it decodes
   messages (and so needs each service's `.proto`) or only relays them.
2. **How gRPC fits next to plain HTTP routes** without changing them.
3. **How the gateway's own errors reach a gRPC client**, since the
   middleware chain answers refusals with HTTP statuses and error bodies
   that gRPC clients can't read.
4. **Which resilience features apply to calls that can stream for
   hours**, since retries, breakers, and timeouts were built for
   request/response traffic.

## Decision

### A transparent relay of length-prefixed messages

The gateway never decodes a message. It reads each 5-byte prefix
(compressed flag and length), checks the length against
`max_message_bytes` and the message rate, and streams the payload
through a pooled buffer, flushing after every message. It needs no
`.proto` and no generated code, works with any codec or compression,
and costs the same for every service. All four call types are the same
relay: the client's messages go to the backend through a pipe fed as
they arrive, and the backend's go back as they arrive, so either side
can stream while the other does.

Decoding was rejected. It would need every service's descriptors at
the gateway, kept in step with every deploy, to do nothing the relay
can't, since routing, auth, and limits only need the method path and
metadata.

Metadata, trailers, `grpc-status`, `grpc-message`, and status details
pass through unchanged. The deadline is the earliest of the client's
`grpc-timeout`, the route's or method's `timeout`, and
`max_stream_duration`, and the backend is sent what is left of it.
A cancelled client resets the backend stream at once. A backend that
ends the call ends it for the client, even while the client's side is
still open.

### Opt-in per route, matched by service and method

A route becomes a gRPC route with `grpc.enabled`; without it, nothing
changes. Plain HTTP requests never match a gRPC route, and a gRPC call
that matches no `grpc.match` rule falls back to `path_prefix` / `host`
routes, where it is proxied as before. Match rules rank an exact method
above a service above a prefix (longest first), so one method can be
moved to another backend without touching the rest. Per-method entries
override timeouts, message limits, rate limits, and retry for a method
or a service.

gRPC routes reach backends over HTTP/2 only: `https://` with the
route's `backend_tls`, or cleartext h2c only with `backend_h2c: true`,
so a plain `http://` target can't silently mean "unencrypted" on a
route that used to need TLS. On the listener, ALPN offers `h2` and
`http/1.1`; cleartext h2c needs `server.http2.allow_h2c` and is refused
together with TLS.

### Gateway errors are trailers-only gRPC statuses

A `GRPCErrors` middleware sits right inside the tracing handler, ahead
of access control. For a gRPC call the gateway answers as gRPC, it
intercepts any non-gRPC HTTP error written further down and replaces it
with a trailers-only response: HTTP 200, `content-type:
application/grpc`, `grpc-status` mapped from the HTTP status, and the
error text as `grpc-message`. Headers set along the way (`Retry-After`,
`X-RateLimit-*`, `WWW-Authenticate`) go out as metadata. The mapping
follows what the HTTP status means at the gateway, not gRPC's generic
HTTP-to-gRPC table:

| Gateway answer | HTTP | gRPC status |
|---|---|---|
| Rate limited, message or stream limit | 429, 413 | `RESOURCE_EXHAUSTED` |
| Missing or invalid credentials | 401 | `UNAUTHENTICATED` |
| Blocked IP, missing scope | 403 | `PERMISSION_DENIED` |
| No healthy backend, open circuit, backend unreachable | 503, 502 | `UNAVAILABLE` |
| Deadline, idle stream, max duration | 504, 408 | `DEADLINE_EXCEEDED` |
| No route, reflection not allowed | 404 | `UNIMPLEMENTED` |

gRPC's own table maps 429 to `UNAVAILABLE`, which tells clients to
retry at once; a rate limit is `RESOURCE_EXHAUSTED`, which tells them to
back off. A blocked address is `PERMISSION_DENIED`, not `UNAVAILABLE`,
so it isn't mistaken for an outage.

Keeping the existing middleware and translating its output was chosen
over teaching every middleware to speak gRPC. Auth, access control, and
the rate limiter stay as they are, and any refusal added later is
translated without work. Errors the relay itself produces (limits,
deadlines, unreachable backends) are written as gRPC statuses directly:
as trailers once headers are out, or trailers-only before. Responses
that are already gRPC pass through untouched.

### Resilience built for long-lived calls

- **Rate limiting**: one token per call, at its start, like a WebSocket
  handshake. Messages within a call are limited separately by
  `stream_message_rate`.
- **Load balancing**: one pick per call; a stream stays on its backend.
- **Circuit breakers** hear about a call once, when the backend's
  response headers arrive. A call counts as failed when the backend
  couldn't be reached, reset the stream, or answered at once with
  `UNAVAILABLE`, `INTERNAL`, or `DATA_LOSS` (trailers-only). A backend
  that has started answering is up, so a stream that runs for an hour,
  or fails after its first messages, doesn't trip the breaker. Client
  cancellations and application errors don't count either.
- **Retries**: never for streams, and never by `proxy.retry` alone.
  Once a message has crossed, a retry could repeat an effect the client
  already saw. A unary call is retried only on a method marked
  `retry_on_unavailable`, only on `UNAVAILABLE` before any response,
  with the single request message buffered for the replay.
- **Timeouts**: `proxy.timeout` and the server's read and write
  timeouts don't apply. `max_stream_duration`, `stream_idle_timeout`,
  and per-client and per-route stream caps bound a call instead.
- **Shutdown and reload**: a shutdown sends every HTTP/2 connection a
  GOAWAY, gives open streams `server.http2.drain_timeout`, then ends
  them with `UNAVAILABLE` as trailers. A reload leaves open streams
  alone. Streams on a backend the reload removed get the route's
  `drain_timeout`, like other requests.

## Consequences

- Any gRPC service can be put behind the gateway without giving it
  descriptors, and routes without a `grpc` section are untouched.
- The gateway can't act on message contents: no per-field validation,
  transformation, or caching of gRPC calls. Config refuses `transform`
  and `validation` on gRPC routes rather than ignoring them, and the
  cache is never consulted for a gRPC call.
- Clients see standard gRPC statuses for everything, with codes chosen
  for the right client behaviour, at the cost of one buffered
  middleware on the gRPC path. Errors are capped at 512 bytes of
  message, and the middleware isn't involved once a call is relayed.
- Backend stream resets are classified from net/http's error text,
  since its HTTP/2 stream error type isn't exported. The text has been
  stable for as long as Go has had HTTP/2, and tests cover it.
- Metrics label calls by service and method, which clients choose, so
  each route reports at most 200 distinct pairs and the rest as
  `_other`.
