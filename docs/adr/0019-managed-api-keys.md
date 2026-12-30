# 19. Managed API keys: peppered HMAC hashes, ids in the key, and revocation by polling a version

## Status

Accepted

## Context

Keys in `auth.api_keys` sit in the config file in plain text, and adding
or revoking one means editing it and reloading every instance. Teams need
keys they can create, limit, rotate, and revoke at runtime, that a leaked
database or config doesn't give away, without a store round trip on every
request.

## Decision

**Hashing.** A secret is stored as `HMAC-SHA256(pepper, id ":" secret)`.
The pepper comes from an environment variable or a file, never from the
config or the store, so a leaked store alone can't be tested against
guesses. We didn't choose argon2id: it exists to slow down guessing
passwords, and these secrets are 256 random bits, so there is nothing to
guess, while it would cost every uncached request milliseconds of CPU and
megabytes of memory. Binding the id in means a hash copied onto another
record doesn't verify. The cost: changing the pepper invalidates every
key, since the secrets needed to hash again aren't kept.

**Key format.** `<prefix>_<id>_<secret>`, e.g. `gk_live_3f9c1b7e5a2d_…`:
a prefix secret scanners can match, a public 12-character id to look the
key up and name it by, and 52 base32 characters of secret from
crypto/rand. Looking up by id means one read and one constant-time
comparison however many keys there are. An id that doesn't exist is
compared with a dummy hash and answered exactly like a wrong secret.

**Imported config keys** have no id in them. Theirs is the start of the
key's SHA-256, the fingerprint already used in metrics, so clients keep
the key they have until it's rotated.

**Precedence.** Config keys are checked first, then managed ones. A key
in both therefore acts as a config key, and revoking its managed copy has
no effect until it's removed from the config.

**Caching.** Records are cached in memory in an LRU for `cache_ttl`.
Unknown ids go in a separate LRU, so a flood of made-up ones can't push
real keys out. Concurrent misses for one key share a read. Expiry and the
rotation grace period are checked on every request, not only on a miss.

**Revocation propagation.** Every change moves a version counter in the
store. Each instance reads it every `poll_interval` (1 s by default, 5 s
at most) and drops its whole cache when it moved, so a revoked key stops
working everywhere within `poll_interval` plus one store round trip.
Polling one small value works the same on Redis, memory, and a file, and
unlike Redis pub/sub a missed message can't leave a revoked key working.
Dropping everything costs one read per key in use after each change,
which is cheap at the rate keys change. `last_used_at` is written in
batches and doesn't move the version.

**Store failures.** Keys never use the in-memory fallback the rate
limiter has: it would be empty, or hold stale keys. While the store is
down, keys read within `stale_grace` (5 minutes) keep working and any
other is refused.

**Owners.** Rate limits, quotas, and sticky splits count by owner rather
than by key, so making more keys doesn't get anyone more, and rotating
resets nothing.

## Consequences

- While the store is unreachable, a key revoked just before the outage
  can keep working on an instance that didn't see the change, for up to
  `stale_grace`. Lower it to trade availability for a tighter bound.
- `max_keys_per_owner` is exact on one instance; two instances creating
  keys for one owner at the same moment can go over it by one.
- Failed lookups are limited per instance, not across the fleet.
- The file backend is for a single instance: nothing locks the file
  between processes.
