# Architecture

```mermaid
flowchart TD
    A[app containers] -->|egress TCP| B[(netfilter redirect<br/>pod netns)]
    B --> C[Lightrail transparent listener]
    C --> D{rule match?}
    D -- no --> E[403 egress_denied]
    D -- yes --> F[mask request]
    F --> G[inject secrets]
    G -- unavailable --> H[502 secret_resolution_failed]
    G --> I[validate JSON Schema]
    I -- invalid --> J[403 schema_validation_failed]
    I -- valid --> K{cache lookup}
    K -- hit --> L[serve cached response]
    K -- miss --> M[upstream dial / TLS]
    M --> N[mask response]
    N --> O[store 2xx in cache<br/>when cache_ttl is set]
    O --> P[write response to client]
    N --> P
    L --> P
    C --> Q[OpenTelemetry traces & metrics]
```

Streaming SSE/NDJSON responses without response body masking skip the
cache/store path and relay chunk-by-chunk; body masking on a stream takes the
bounded buffered path and streams are never cached.

## Key design decisions

- **Transparent capture**, no sidecar protocol. Traffic is redirected by
  netfilter (`SO_ORIGINAL_DST`) inside the pod or local network namespace;
  Lightrail demuxes by port, SNI/ALPN, and magic bytes.
- **Fail-closed policy order.** For a matched HTTP request, masking runs first,
  then secret injection, then JSON Schema validation, then the response cache
  lookup. Upstream responses are masked before cache storage and before they
  are written to the client. Any stage that cannot inspect or satisfy the
  traffic rejects the request instead of forwarding it.
- **MITM allowlist.** TLS is passed through by default and intercepted only
  for configured upstreams, so most egress stays end-to-end encrypted.
  Interception negotiates HTTP/1.1 only (ALPN) and re-dials upstream with the
  requested host as SNI, so existing HTTPS SDKs work with only the CA trust
  setting.
- **Incremental streams.** Responses typed as SSE (`text/event-stream`) or
  NDJSON/JSONL are relayed chunk-by-chunk with HTTP/1.1 chunked encoding
  instead of being buffered, so LLM token streams stay interactive while still
  being bounded by `max_response_bytes`. Body masking on a stream buffers it
  so masking is never skipped; streams are never cached.
- **UDP/QUIC fallback.** Transparent capture is TCP-only, so the redirect
  (installed via the sidecar binary's `--install-redirect` mode) rejects
  non-DNS UDP in the shared namespace; HTTP/3 clients fall back to TCP and
  cannot bypass policy (DNS and loopback are exempt).
- **Manual Kubernetes injection.** An init container runs the same image with
  `--install-redirect` (pure-Go nftables over netlink, root + `NET_ADMIN`,
  then exits); a non-root sidecar does the proxying. No shell dependency, no
  control plane, no CRDs.
- **Structured YAML rules**, not a scripting language. Each endpoint rule
  selects JSON Schema request validation.
- **Bounded concurrency.** Connections and the two copy directions of each
  connection run on worker pools sized from
  `throughput.max_concurrent_connections`, so a burst of egress cannot exhaust
  file descriptors or goroutines. Shared per-rule state is read-only after
  startup and stored in `sync.Map`.
- **Egress only** in v1.

## See also

- [Configuration](configuration.md)
- [Kubernetes deployment](kubernetes.md)
