# 13. OAuth2 token introspection: cached by token hash, fail closed by default

## Status

Accepted

## Context

Routes can now accept opaque OAuth2 bearer tokens, checked by asking the
authorization server's RFC 7662 introspection endpoint. Unlike a JWT, an
opaque token can't be verified locally: every check is a network call to
another service. That raises four questions:

1. **How to keep the cost down** without letting a revoked token through
   for long.
2. **What to do when the authorization server is down**, since a gateway
   that can't check tokens has to either refuse everyone or trust what it
   can't verify.
3. **How to keep a flood of requests**, legitimate or not, from becoming
   a flood of calls to the authorization server.
4. **How to keep tokens and the client secret secret**, when they pass
   through caches, logs, traces, and headers.

## Decision

### Cache results in the shared store, keyed by the token's SHA-256

Introspection results are cached in the store the rate limiter already
uses: in memory for one instance, Redis for a fleet, so one instance's
answer serves them all.

- **The key is a hash.** A token is stored as
  `introspection:<namespace>:<sha256(token)>`. The raw token is never a
  key, a value, or a log field. The namespace is a hash of the endpoint
  URL and client ID, so a reload that points at another authorization
  server never reads the old one's answers.
- **TTL = min(`cache_ttl`, the token's remaining lifetime).** A result is
  never reused past the token's `exp`, and an already-expired token is
  never cached. `cache_ttl` defaults to 30 seconds. That is the revocation
  window: a token revoked at the authorization server can still get
  through for up to `cache_ttl`. Shorter is safer and costs more calls.
- **The policy runs on every request**, cache hits included: `exp`,
  `nbf`, `iss`, `aud`, and the required scopes are checked against the
  cached response each time, so a reload that tightens them applies at
  once, and an endpoint that calls an expired token active isn't
  believed.
- **Negative results are cached only on request.** With
  `negative_cache_ttl`, an inactive answer is cached (as just
  `{"active":false}`) so the same bad token, sent again and again, costs
  one call per period. It's off by default: it doesn't help against
  random guesses (each is a new key), only against repeats.
- **A store outage costs latency, not correctness.** If the store can't
  be read or written, the endpoint is asked every time.

The alternatives were an in-process cache (cheaper, but each instance
pays separately and a fleet sees N times the traffic) and no cache (every
request pays a round trip to the authorization server, and its outage is
the gateway's outage at once).

### Collapse concurrent calls, and protect the endpoint

- **Singleflight.** Concurrent requests with the same uncached token share
  one call, keyed by the token hash. The shared call runs on a context
  detached from the first caller's cancellation (keeping its trace), so
  one client hanging up doesn't fail the others waiting on it; the
  client timeout still bounds it.
- **A connection pool of its own**, with a per-call timeout, so a slow
  authorization server ties up neither the backend pools nor requests
  for longer than `timeout`.
- **A circuit breaker.** After `failure_threshold` consecutive failures
  the endpoint isn't called for `open_duration`, then one trial call
  decides whether it's back. "Inactive" is an answer, not a failure.
- **A per-address limit on calls.** Each source address (the one access
  control resolved, else the connection peer, never a header) has a
  token bucket of introspection calls. Cached tokens, and requests that
  join a call already under way, cost nothing. Without it, anyone could
  make the gateway call the authorization server once per made-up token.
  Over the limit, a request gets 429 without a call.

Access control runs before auth, so a blocked address never causes a
call at all.

### Fail closed by default; stale results only by explicit choice

When the endpoint can't answer (unreachable, slow, a non-200 status, a
malformed body, the breaker open), the token's validity is unknown.
`on_error` decides what happens:

- **`fail_closed` (the default)** answers 503. No token is accepted
  without the endpoint's word for it.
- **`stale_while_error`** accepts a cached result past its `cache_ttl`,
  but only for a token the endpoint confirmed **active** within the last
  `max_stale` (default 5 minutes), and still subject to the policy,
  including `exp`. Entries are kept that long for the purpose, never past
  the token's expiry. A token the gateway has never seen, or saw inactive,
  is refused as with `fail_closed`.

The trade-off of `stale_while_error` is explicit: during an outage, a
token revoked up to `max_stale` before it keeps working until the outage
ends or `max_stale` runs out, in exchange for existing sessions staying
up. There is no "fail open" mode that accepts unverified tokens, and
none can be configured.

### Nothing secret leaves its place

- The client secret is read from an environment variable or a file,
  never from the config file, and is re-read on reload (so it can be
  rotated). Errors name the variable or file, never the value.
- The client authenticates with HTTP Basic over https: an `http://`
  endpoint is refused unless `allow_insecure_http` is set, which logs a
  warning at every load. Credentials in the endpoint URL are refused.
- Redirects are followed only on the endpoint's own host and scheme. A
  redirect elsewhere fails the call rather than hand the token (in a
  re-sent body) to another host. Responses are capped at
  `max_response_bytes`.
- Tokens never appear in logs, spans, metrics, error bodies, or the admin
  API. Log lines and span attributes carry a fixed reason (`inactive`,
  `expired`, `insufficient_scope`, `endpoint_error`, ...). Clients only
  learn 401, 403, 429, or 503, with an RFC 6750 challenge.
- Claims forwarded to the backend (`forward_claims`) go in headers whose
  client-sent copies are deleted on **every** route before auth runs, so
  a backend that trusts `X-Auth-Subject` can't be fooled through any
  route or credential type. Values with control characters or over 4 KiB
  are dropped, and credential, hop-by-hop, and forwarding headers can't
  be used.

### Health checks are let through without a call

On introspection routes, `GET` and `HEAD` requests for exactly
`/healthz`, `/health`, `/livez`, or `/readyz` skip introspection and are
forwarded. Load balancer probes carry no token, and if they needed one,
an authorization server outage would fail every gateway's health check,
turning a degraded service (503s for new tokens) into a total outage.
Only those exact paths and methods are exempt. The metrics endpoint and
admin API are served outside the gateway pipeline and never reach auth.

## Consequences

- With a warm cache, an authenticated request costs a store read and a
  hash (a few microseconds in memory, a round trip with Redis), not a
  call. Cold tokens cost one call each, however many requests carry them.
- Revocation takes effect within `cache_ttl`, and within `max_stale`
  during an outage with `stale_while_error`. Deployments needing
  immediate revocation should lower `cache_ttl` and keep `fail_closed`.
- An authorization server outage means 503s for introspection routes by
  default. Other auth modes and routes are unaffected, and health checks
  keep passing.
- Cached introspection responses (which may include a username or other
  claims) sit in the store for up to `cache_ttl` (or `max_stale`); a
  shared Redis should be treated as holding personal data.
- The per-address limit counts per instance, so a fleet allows N times
  the configured rate in total, and clients behind one NAT share it.
- A broken introspection setup (an unset secret, an invalid endpoint)
  fails startup and reloads, like any other config error. The previous
  introspector, with its warm breaker and connection pool, is kept until
  then.
