# 15. Response compression: in the router, outside the cache, gzip and brotli at moderate levels

## Status

Accepted

## Context

Clients of JSON and text APIs behind Gatekeeper pay for bytes the
gateway could shrink by a factor of five or more, and many backends
don't compress, or do it inconsistently. Compression at the gateway
has to settle five things:

1. **Whether it's on by default**, given BREACH and the CPU it costs.
2. **Where it runs** relative to response transforms, the cache,
   retries, and the middleware chain.
3. **How it interacts with the response cache**, which serves one
   stored response to many clients whose `Accept-Encoding` differs.
4. **Which algorithms and levels**, and how much memory and CPU a
   response may take.
5. **How to decide** whether to compress a response, before its body
   is known, without breaking streams, ranges, or conditional requests.

Inflating compressed request bodies is a smaller sixth question: where
it runs and how it is bounded.

## Decision

### Opt-in per route, with BREACH in mind

A route compresses only with `compression.enabled: true`. A route without
it gets no writer wrapper, so its responses are byte-for-byte what they
were. That keeps the cost of the feature at one nil check, and it keeps
BREACH out of reach for routes nobody has thought about. BREACH recovers
a secret from a compressed response that also reflects attacker-chosen
input, by watching the size change. The gateway can't tell which
responses mix the two, so it can't make compression safe in general.
It gives operators the tools instead: compression is off by default,
`skip_paths` exempts the parts of a route that render secrets next to
user input, and `skip_when_authenticated` leaves every response to a
request with credentials uncompressed.

The admin listener, `/metrics`, and the health check paths are never
compressed, whatever the route says. Probes and scrapers read them as
they are, and they aren't worth the CPU.

### In the router, outside the response transform and the cache

The router wraps the response writer after it has matched the route,
picked the traffic split variant, and decided on fault injection, and
before it applies the response transform and the cache. As a result:

- **Transforms run first.** A `set_headers` that fixes a backend's
  `Content-Type` decides whether the response is compressible, and the
  compressor sees the final headers.
- **The cache sits inside it**, so it stores what the backend sent (see
  below).
- **Retries never reach it.** The retry transport returns only the final
  attempt's response to the reverse proxy, so the body of a failed
  attempt is never written, compressed or not. A response that fails
  partway (a connection reset, injected or real) is discarded along with
  the compressor's state.
- **WebSocket upgrades and gRPC calls** are never wrapped. A hijacked
  connection has no body to compress, and gRPC compresses its own
  messages. Config also refuses compression on a gRPC route.
- **Auth, rate limiting, and access control** have already run, so a
  refused request is answered by the middleware uncompressed, and
  `skip_when_authenticated` sees the request's credentials.

Running it as middleware around the whole chain was rejected. The
middleware can't know the route, and gateway errors are tiny and gain
nothing from compression.

### The cache stores uncompressed bodies, and compression happens per client

On a compressing route the gateway forwards the request with
`Accept-Encoding: identity`, so the backend sends the body uncompressed,
and that is what the cache stores. Every client is compressed from it in
its own encoding, on a hit as on a miss. One entry serves gzip, br, and
identity clients alike. If a backend ignores the request and answers
with a `Content-Encoding` anyway, the response is passed through to that
client unchanged and is not stored, because replaying it to a client
that doesn't accept the encoding would break that client.

Two alternatives were rejected:

- **Keying the cache by encoding** (or by `Vary: Accept-Encoding`)
  multiplies the entries for one URL by the number of distinct
  `Accept-Encoding` values clients send, each a separate miss to the
  backend. It also stores the same content several times in Redis.
- **Storing the compressed body** and inflating it for clients that
  don't accept that encoding costs CPU on hits too, ties the stored
  entry to one algorithm and level, and makes a reload that changes the
  level serve stale settings until entries expire.

The cost of this choice is CPU on every hit: a cached 32 KB response is
compressed again for each client. At the default levels that is about
0.1 ms for gzip and 0.35 ms for br (see the benchmark below), well
under the cost of the round trip that the hit saved.

### gzip and br, at moderate levels, with bounded memory

gzip comes from the standard library. Every client supports it. br comes
from [andybalholm/brotli](https://github.com/andybalholm/brotli), a pure
Go port, so the build keeps needing no cgo. Browsers send `br` for
HTTPS, and it compresses JSON 5–15% smaller than gzip. The default
preference is `[br, gzip]`, and the client's q-values decide first.
`deflate` was left out because its wire format is ambiguous in practice
(zlib or raw). `zstd` would fit the same `Encoder` interface, but it
was not needed now.

Defaults come from [`internal/compression/bench_test.go`](../../internal/compression/bench_test.go)
on typical API JSON (Windows, 13th Gen Intel Core i9-13900KF; ratio is
compressed size over original size):

| Body | gzip 1 | gzip 6 | gzip 9 | br 0 | br 4 | br 6 | br 11 |
|---|---|---|---|---|---|---|---|
| 1.2 KB | 6 µs, 0.39 | 8 µs, 0.37 | 50 µs, 0.37 | 13 µs, 0.44 | 35 µs, 0.35 | 37 µs, 0.33 | 1.9 ms, 0.30 |
| 32 KB | 48 µs, 0.18 | 124 µs, 0.15 | 633 µs, 0.14 | 90 µs, 0.22 | 346 µs, 0.14 | 487 µs, 0.13 | 39 ms, 0.11 |
| 258 KB | 0.52 ms, 0.16 | 1.0 ms, 0.14 | 5.4 ms, 0.12 | 0.46 ms, 0.19 | 2.2 ms, 0.13 | 3.8 ms, 0.10 | 375 ms, 0.07 |

gzip 6 is the default: level 9 takes five times as long to save
another 1–2 points. br 4 is the default: on a 32 KB body it is as small
as gzip 9 in about half the time. br 11
is two orders of magnitude slower. It suits precompressed static
assets, not responses compressed per request, so the config allows it
but the README warns against it.

Memory is bounded per response. The brotli window is fixed at 2^18
bytes (256 KiB) instead of the library's default of 4 MiB. Encoders are pooled per algorithm and level, so a busy route
reuses them instead of allocating gzip's tables or brotli's window per
response. A response of unknown length is held in memory only up to
`min_size_bytes`, which config caps at 1 MiB.

### Deciding from the headers, and buffering only up to the threshold

The decision is made when the response's headers are written, from the
headers alone, in a fixed order:

- not on HEAD, 204, 304, or 101;
- not when the backend set its own `Content-Encoding`;
- not for a type outside `content_types`, a type already compressed
  (images other than SVG, audio, video, fonts, archives, PDF), or gRPC;
- not for a stream type (`text/event-stream`,
  `multipart/x-mixed-replace`);
- not with `Cache-Control: no-transform`;
- not for a 206 or any `Content-Range`;
- not when the client accepts no allowed algorithm;
- not when a known `Content-Length` is under `min_size_bytes`.

Each "not" has a bounded skip reason for metrics. When the length is
unknown, the body is held until it reaches `min_size_bytes`. A body
that ends first goes out uncompressed. A flush that arrives while body
bytes are held back means a stream that wants its bytes delivered now,
so the stream goes out uncompressed from then on. A flush before any
body arrives is ignored. `httputil.ReverseProxy` sends one for every
response of unknown length, stream or not, and treating it as a stream
would leave most chunked responses uncompressed. Once compression has
started, a flush flushes the encoder (gzip's and brotli's sync flush),
so a stream still reaches the client message by message.

A compressed response loses its `Content-Length`, gets
`Content-Encoding` and `Vary: Accept-Encoding` (added to any `Vary`
there, never replacing it), and a strong `ETag` becomes weak, since
the bytes differ from the uncompressed representation. If-None-Match
uses the weak comparison, so revalidation still works. A 304 for a
request that negotiated an encoding gets the same `Vary` and weak
`ETag`, so caches keep matching it to the compressed 200.

### Request bodies are inflated before validation, within a limit

With `decompress_requests`, a gzip request body is inflated in the
router, once the route is known and before OpenAPI validation, so the
validator and the backend both see the plain body. Both the
compressed input and the inflated output are capped at
`max_decompressed_bytes`, so a zip bomb stops at the cap (413). A body
that isn't valid gzip gets 400. Any other encoding gets 415 with
`Accept-Encoding: gzip`, as RFC 7694 suggests. It's per route and off
by default: inflating costs memory up to the cap for every such
request, and backends that accept gzip themselves don't need it.

## Consequences

- Routes without a `compression` section, and every route's WebSocket,
  gRPC, health, and metrics traffic, behave exactly as before.
- Backends on a compressing route always get `Accept-Encoding: identity`
  and never compress for the gateway. A backend that compresses anyway
  isn't cached on that route.
- Cache hits cost compression CPU, bounded by the levels above. In
  exchange there is one entry per URL and no stale-encoding entries
  after a reload.
- A stream that flushes before `min_size_bytes` of body goes out
  uncompressed. A small chunked response that the backend writes and
  flushes in tiny pieces can too. Lowering `min_size_bytes` or setting
  `Content-Length` avoids that.
- Strong `ETag`s on compressed responses become weak, so a client that
  uses them for `If-Match` or range requests can no longer do so on
  compressed responses. Range requests themselves are never compressed.
- BREACH protection is the operator's job. The documentation and the
  example config say so where compression is configured.
