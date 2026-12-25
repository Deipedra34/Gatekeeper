# 18. Usage quotas: counters in the shared store, calendar-aligned periods, and fail-open by default

## Status

Accepted

## Context

Rate limits cap how fast a client sends; plans and fair-use policies
need to cap how much it sends in an hour, a day, or a month. Those totals
have to agree across every gateway instance, reset when an operator
expects ("on the 1st"), and never charge a client for requests the
gateway refused or a backend failed.

## Decision

**Counter storage.** Counters live in the gateway's existing store, one
key per period window, scope (account-wide or a group), and client:
`quota:<period>:<window>:<scope>:<client>`. A new optional store
interface, `Counters`, adds several keys in one atomic step (a Lua script
on Redis, the mutex on the memory store) and reads them in one MGET. Each
key is created with an absolute expiry, an hour after its window ends
(plus `retention`), so nothing needs cleaning up. Admin overrides and
grants are one JSON document per client, updated with compare-and-swap.
The "clients past 80%" gauge reads per-window counters bumped by the one
request whose increment crossed the threshold, so it needs no scan and no
per-client label. A Redis Cluster would need hash tags in these keys; the
store uses a single-node client today.

**Check, then commit.** The check reads the counters before the request
is forwarded; the commit adds the request's cost once it's known to
count: forwarded and answered below 500 (5xx only with
`count_failed_requests`), or a cache hit (unless `count_cache_hits` is
off). Reserving first and refunding would bound overshoot more tightly,
but charges in-flight requests and leaks reservations when an instance
dies; we accept that concurrent requests of one client can overshoot a
limit by as many as are in flight at once.

**Period alignment.** Calendar periods follow a configured IANA zone
(UTC by default, tzdata embedded so it works on Windows and scratch
images): an hour starts at :00 on that wall clock, found by stepping back
from the instant so a repeated DST hour is two windows; a day runs
midnight to midnight (23 or 25 hours on DST days); a month runs from the
1st to the 1st. Window ids are local dates (or Unix starts for hours), so
every instance names the same window the same way. Rolling periods count
in epoch-aligned UTC buckets (hourly for 24 hours, daily for 30 days),
trading second-exact expiry for a fixed number of keys per check.

**Fail-open by default.** Redis outages are already absorbed by the
FallbackStore, which counts in memory per instance until Redis returns;
quotas respect it rather than bypassing it. When the store still fails,
`on_store_error: fail_open` lets the request through and logs loudly, as
the rate limiter does: a quota is a business limit, and an outage of its
store shouldn't become an outage of the API. `fail_closed` (503) is there
for deployments where exceeding a quota costs more than refusing traffic.

## Consequences

- Routes and tiers without a quota pay one map lookup: no store access,
  no headers.
- A quota-enabled request costs two store reads (admin document,
  counters) and one atomic write.
- During a Redis outage, each instance counts alone, so a client can use
  up to its quota once per instance until Redis is back.
- Admin overrides apply where a client already has a quota; a tier
  without one is never looked up.
