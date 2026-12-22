# Architecture

```mermaid
flowchart TD
    A[app containers] -->|egress TCP| B[(netfilter redirect<br/>pod netns)]
    B --> C[Lightrail transparent listener]
    C --> D{rule match?}
    D -- no --> E[deny: egress_denied]
    D -- yes --> F[resolve secrets]
    F --> G[validate JSON Schema]
    G -- invalid --> H[403 schema_validation_failed]
    G -- valid --> I[upstream TLS/mTLS]
    C --> J[OpenTelemetry traces]
```

## Key design decisions

- **Transparent capture**, no sidecar protocol. Traffic is redirected by
  netfilter (`SO_ORIGINAL_DST`) inside the pod or local network namespace;
  Lightrail demuxes by port, SNI/ALPN, and magic bytes.
- **MITM allowlist.** TLS is passed through by default and intercepted only
  for configured upstreams, so most egress stays end-to-end encrypted.
- **Manual Kubernetes injection.** An init container installs redirect rules;
  a non-root sidecar does the proxying. No control plane, no CRDs.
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
