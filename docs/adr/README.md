# Architecture Decision Records

Short records of the architectural choices behind Gatekeeper, in the
format: Title, Status, Context, Decision, Consequences.

1. [Token Bucket as the default rate-limiting algorithm](0001-token-bucket-as-default.md)
2. [Redis + Lua scripts for atomic distributed rate limiting](0002-redis-lua-atomic-operations.md)
3. [A Store interface to decouple algorithms from storage backends](0003-store-interface-abstraction.md)
4. [FallbackStore for graceful degradation when Redis is unreachable](0004-fallback-store-graceful-degradation.md)
5. [OpenTelemetry with OTLP for distributed tracing](0005-opentelemetry-otlp-tracing.md)
6. [Load balancing: per-backend state, per-attempt selection, and drain-on-reload](0006-load-balancing.md)
7. [Admin API on a separate, authenticated listener](0007-admin-api-separate-listener.md)
8. [Request and response transformation with a fixed variable whitelist](0008-request-response-transformation.md)
9. [IP access control: sorted range tables and right-most-untrusted client addresses](0009-ip-access-control.md)
10. [Traffic splitting: bucket hashing in config order and one-way, per-instance rollback](0010-traffic-splitting.md)
11. [Fault injection: decided in the router, injected per backend attempt, off by default](0011-fault-injection.md)
12. [OpenAPI request validation: kin-openapi, in the router, on a bounded copy of the body](0012-openapi-request-validation.md)
13. [OAuth2 token introspection: cached by token hash, fail closed by default](0013-oauth2-token-introspection.md)
14. [gRPC: a transparent, per-route relay with gateway errors as gRPC statuses](0014-grpc-transparent-proxy.md)
15. [Response compression: in the router, outside the cache, gzip and brotli at moderate levels](0015-response-compression.md)
16. [Request mirroring: fire-and-forget after the response, credentials stripped by default](0016-request-mirroring.md)
17. [Service discovery: background sources, diffed swaps, slow start, and refusing empty results](0017-service-discovery.md)
18. [Usage quotas: counters in the shared store, calendar-aligned periods, and fail-open by default](0018-usage-quotas.md)
19. [Managed API keys: peppered HMAC hashes, ids in the key, and revocation by polling a version](0019-managed-api-keys.md)
