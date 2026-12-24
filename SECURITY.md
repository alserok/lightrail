# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| main    | ✅        |

## Reporting a Vulnerability

Please disclose security vulnerabilities responsibly. Do not create a public
GitHub issue for security problems. Instead, contact the maintainer through
GitHub Security Advisories or email the project maintainer.

We will acknowledge your report within 5 business days and keep you informed
of our progress toward a fix.

## Security Model

### Threat Boundaries

Lightrail is an **egress-only sidecar**. Its trust boundary is the pod or
local network namespace in which it runs. The following are within the trust
boundary:

- The sidecar process and its configuration file
- The network namespace where egress is redirected
- The upstream services it proxies to

The following are **outside** the trust boundary:

- The application container sharing the pod (it can observe local traffic)
- The node host and underlying infrastructure
- Any network path between Lightrail and upstream services

### Secrets

- Secret values **never appear in configuration files** — only references
  (e.g. `vault://...`, `aws-sm://...`) are configured.
- Secrets are resolved at egress time and injected into request headers,
  query parameters, or JSON body paths.
- Resolved secrets are held in memory only and are **redacted from logs**.
- Missing, empty, or unresolvable secrets cause requests to be rejected
  (fail-closed); the request is never forwarded without its credential.
- Request masking runs **before** secret injection, so brokered secrets are
  never redacted as if they were user payload data.
- The `env://` scheme reads environment variables directly and requires no
  backend; all other schemes require a configured provider.

### Masking, caching, and streaming

- Masking runs on requests before secret injection and schema validation, and
  on responses **before** cache storage and before the response is forwarded to
  the client. Cached entries are therefore already masked.
- Masking is fail-closed: a matched rule that requires masking cannot be
  satisfied for non-intercepted TLS or non-HTTP (raw) traffic, so the
  connection is rejected. Compressed request bodies and unsupported response
  encodings are also rejected rather than masked or forwarded incorrectly.
- Streaming responses (SSE and NDJSON/JSONL) are never cached, even on rules
  with `cache_ttl`. Streaming still enforces `max_response_bytes`; exceeding it
  aborts the stream.
- If response body masking is configured on a streaming rule, the body is
  buffered up to `max_response_bytes` and masked event-by-event (SSE `data:`
  payloads) or line-by-line (NDJSON), preserving framing. Masking is never
  skipped to keep the stream incremental; header-only masking leaves the stream
  incremental.
- Cache backend failures fail open (read errors are treated as misses and
  write errors are logged), but masking and schema validation always run, so a
  broken cache never serves unmasked data or bypasses policy.

### Transparent redirect privilege boundary

- `lightrail-sidecar --install-redirect --config …` is a one-shot privileged
  step (root or `CAP_NET_ADMIN`). It reads the listener port from the config,
  programs the current network namespace with pure-Go nftables over netlink,
  and exits.
- The sidecar process itself runs unprivileged as the distroless nonroot user
  (uid `65532`). Redirect rules exempt that uid, loopback, and port 53 so the
  sidecar's own upstream, Vault, Redis, and DNS traffic does not loop back.
- All other outbound TCP is redirected to the sidecar listener with
  `SO_ORIGINAL_DST` preserving the original destination. Non-DNS UDP is
  rejected so QUIC/HTTP3-capable clients fall back to TCP instead of bypassing
  policy.
- Installing requires a Linux kernel with nftables support; it is not available
  on Windows or macOS (use Docker Desktop's Linux/WSL2 backend there).

### TLS Interception (MITM)

- TLS is passed through by default and is **intercepted only for hosts listed
  in `mitm_hosts`**.
- MITM requires a CA certificate/key pair (`mitm_ca_cert`, `mitm_ca_key`).
- Lightrail generates a leaf certificate per SNI host signed by the CA.
- Clients must trust the configured CA to avoid certificate warnings.
- Schema validation, masking, and secret injection are applied after TLS
  termination, before re-encrypting to the upstream. Intercepted connections
  negotiate HTTP/1.1 only (ALPN), and the upstream TLS connection uses the
  requested host as SNI.

### Configuration

- Configuration is strictly validated at startup (`lightrail-sidecar --validate --config …` runs the same checks pre-deploy).
- Zero rules means deny-all — no egress is permitted without a matching rule.
- `inject.env` and `inject.metadata` are rejected for outbound HTTP.
- Kubernetes provider is namespace-scoped: bindings can only read secrets in
  the configured namespace.

### Supply Chain

- `govulncheck` runs in CI against all dependencies.
- `go test -race` runs in CI on Linux.
- Dependencies are pinned in `go.mod`/`go.sum`.

## Secure Deployment

1. Run the sidecar as a non-root user. Run `--install-redirect` only as a
   one-shot privileged init/startup step (root + `NET_ADMIN`), never alongside
   the long-running sidecar process.
2. Mount configuration via a read-only ConfigMap.
3. Provide provider credentials through workload identity (IRSA, workload
   identity, managed identity, etc.) — never hardcode tokens.
4. For MITM, distribute the CA certificate to client workloads that need to
   trust Lightrail's leaf certificates.
5. Restrict network access to the sidecar's listener port.

## Disclosure Policy

We aim to:

- Acknowledge reports within 5 business days
- Provide a status update every 7 days until resolution
- Credit reporters in release notes (unless they request anonymity)
