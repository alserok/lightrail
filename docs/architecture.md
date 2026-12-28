# Architecture

```mermaid
flowchart TD
    A[app containers] -->|egress TCP| B[(netfilter redirect<br/>pod netns)]
    B --> C[Lightrail transparent listener]
    C --> D{rule and request match?}
    D -- no --> E[403 egress_denied]
    D -- yes --> F{destination binding<br/>and DNS policy}
    F -- denied --> E2[403 destination_denied]
    F -- ok --> R{rate limit}
    R -- exceeded --> R2[429 rate_limited]
    R -- ok --> F2[mask request]
    F2 --> G[inject secrets]
    G -- unavailable --> H[502 secret_resolution_failed]
    G --> I[validate request JSON Schema]
    I -- invalid --> J[403 schema_validation_failed]
    I -- valid --> MCP{MCP tool policy}
    MCP -- denied --> T[403 tool_denied]
    MCP -- ok --> K{cache lookup}
    K -- hit --> L[serve cached response]
    K -- miss --> M[upstream dial / verified TLS]
    M --> N[decode and validate response schema]
    N -- invalid --> RS[502 response_schema_failed]
    N -- ok --> N2[mask response]
    N2 --> O[store 2xx in cache<br/>when cache_ttl is set]
    O --> P[write response to client]
    N2 --> P
    L --> P
    C --> Q[OpenTelemetry traces, metrics, audit]
```

Streaming SSE/NDJSON responses never enter the cache/store path and relay
chunk-by-chunk; response body masking on a stream is applied line-by-line as
complete lines arrive, while `response_schema` on a stream takes a bounded
buffered path so the complete body can be validated before delivery.

## Key design decisions

- **Transparent capture**, no sidecar protocol. Traffic is redirected by
  netfilter (`SO_ORIGINAL_DST`) inside the pod or local network namespace;
  Lightrail demuxes by port, SNI/ALPN, and magic bytes.
- **Fail-closed policy order.** For a matched HTTP request, destination
  binding/SSRF checks and rate limiting run before body work, compressed
  request bodies are decoded when necessary, then masking runs first, then
  scoped secret injection, then request JSON Schema validation and MCP/tool
  policy, then the response cache lookup. Upstream responses are decoded,
  validated against `response_schema`, then masked before cache storage and
  before they are written to the client. Any stage that cannot inspect or
  satisfy the traffic rejects the request instead of forwarding it. Parsed
  configs default to destination binding on, upstream TLS verification on,
  and fail-closed handling of unsupported traffic.
- **MITM allowlist.** TLS is passed through by default and intercepted only
  for configured upstreams, so most egress stays end-to-end encrypted.
  Interception offers `h2` and `http/1.1` via ALPN, serves inspected HTTP/2
  after TLS termination, and re-dials upstream with the requested host as SNI,
  using HTTP/2 when the upstream negotiates it and HTTP/1.1 otherwise, so
  existing HTTPS SDKs work with only the CA trust setting.
- **Protocol demux before policy.** Plaintext HTTP/2 with prior knowledge (h2c)
  is recognized by its connection preface before HTTP/1.x methods. It enters
  the same first-match-wins pipeline as HTTP/1.x and HTTP/2 over MITM TLS.
- **Incremental streams.** Responses typed as SSE (`text/event-stream`) or
  NDJSON/JSONL are relayed chunk-by-chunk instead of being buffered — HTTP/1.1
  chunked encoding or flushed HTTP/2 DATA frames — so LLM token streams stay
  interactive while still being bounded by `max_response_bytes`. Exceeding the
  bound aborts an HTTP/1.1 stream or resets the HTTP/2 stream. Body masking is
  applied line-by-line to complete SSE `data:` payloads/NDJSON lines before
  flushing, so masking is never skipped; `response_schema` needs the complete
  body and therefore takes a bounded buffered path. Streams are never cached
  and streamed compressed bodies (gzip/deflate/br/zstd) can be decoded
  incrementally when masked.
- **DNS policy and UDP/QUIC fallback.** Transparent capture is TCP-only, so
  the redirect (installed via the sidecar binary's `--install-redirect` mode)
  rejects non-DNS UDP in the shared namespace; HTTP/3 clients fall back to TCP
  and cannot bypass policy. Loopback stays exempt. DNS policy can deny domains,
  block internal names and private answers (DNS rebinding), flag tunneling
  patterns, and optionally run a policy-aware UDP/TCP DNS proxy on
  `dns.proxy.listen_port`, in which case client port 53 traffic is redirected
  to that proxy while the sidecar's own upstream DNS stays exempt by uid.
- **Manual Kubernetes injection.** An init container runs the same image with
  `--install-redirect` (pure-Go nftables over netlink, root + `NET_ADMIN`,
  then exits); a non-root sidecar does the proxying. No shell dependency, no
  control plane, no CRDs. A Helm library chart, a ValidatingAdmissionPolicy
  enforcing the sidecar/redirect security contexts, and CI `--validate` /
  `--simulate` checks cover operations.
- **Hot reload.** The sidecar watches its config file, compiles and validates
  the candidate configuration, then atomically swaps the data plane; invalid
  reloads are rejected while the previous generation keeps serving.
- **Structured YAML rules**, not a scripting language. Each endpoint rule can
  refine request matching, request/response JSON Schema validation, MCP/tool
  policy, masking, caching, rate limits, destination binding, and upstream TLS
  (verification, custom CA, mTLS).
- **Bounded concurrency.** Connections and the two copy directions of each
  connection run on worker pools sized from
  `throughput.max_concurrent_connections`, so a burst of egress cannot exhaust
  file descriptors or goroutines. Shared per-rule state is read-only after
  startup and stored in `sync.Map`.
- **Egress only** in v1.

## See also

- [Configuration](configuration.md)
- [Kubernetes deployment](kubernetes.md)
