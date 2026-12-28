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
  connection is rejected. Compressed request bodies are decoded (gzip,
  deflate, br, zstd) under `max_request_bytes` before masking/validation and
  forwarded uncompressed; corrupt, oversized, or unsupported encodings and
  undecodable response encodings are rejected rather than masked or forwarded
  incorrectly.
- Destination binding/SSRF protection is fail-closed for parsed configs: the
  original destination address must match the resolved host and pass CIDR,
  private, loopback, link-local, metadata, unspecified, and multicast checks.
  Explicit CIDR allows still cannot reach link-local metadata unless
  `allow_link_local` is set. DNS policy can additionally deny domains, block
  internal names, reject private DNS answers/rebinding, flag tunneling-like
  queries, and rate-limit DNS clients.
- Plaintext HTTP/2 with prior knowledge (h2c) and HTTP/2 negotiated via ALPN
  after TLS interception enter the same policy pipeline as HTTP/1.x; HTTP/2
  request bodies are bounded by `max_request_bytes` and streaming response
  bodies by `max_response_bytes`.
- Streaming responses (SSE and NDJSON/JSONL) are never cached, even on rules
  with `cache_ttl`. Streaming still enforces `max_response_bytes`; exceeding it
  aborts the HTTP/1.1 stream or resets the HTTP/2 stream so the client sees a
  truncated response rather than a cleanly terminated short body.
- If response body masking is configured on a streaming rule, complete lines
  are masked incrementally before flushing (SSE `data:` payloads and NDJSON/
  JSONL lines), preserving framing; an incomplete line is never emitted
  unmasked. `response_schema` on a stream requires buffering the body within
  `max_response_bytes` so validation happens before delivery. Masking is never
  skipped to keep a stream incremental; streams are never cached. Response
  schema validation runs before response masking, caching, or delivery.
- Cache backend failures fail open (read errors are treated as misses and
  write errors are logged), but masking and schema validation always run, so a
  broken cache never serves unmasked data or bypasses policy.

### Transparent redirect privilege boundary

- `lightrail-sidecar --install-redirect --config …` is a one-shot privileged
  step (root or `CAP_NET_ADMIN`). It reads the listener port from the config,
  programs the current network namespace with pure-Go nftables over netlink,
  and exits.
- The sidecar process itself runs unprivileged as the distroless nonroot user
  (uid `65532`). Redirect rules exempt that uid, loopback, and (when no DNS
  proxy is enabled) port 53 so the sidecar's own upstream, Vault, Redis, and
  DNS traffic does not loop back. When `dns.proxy.enabled` is set, client
  port 53 TCP/UDP is redirected to the policy-aware DNS proxy on
  `listen_port`, while the proxy's own upstream queries remain exempt via uid
  `65532`.
- All other outbound TCP is redirected to the sidecar listener with
  `SO_ORIGINAL_DST` preserving the original destination. Non-DNS UDP is
  rejected so QUIC/HTTP3-capable clients fall back to TCP instead of bypassing
  policy.
- Installing requires a Linux kernel with nftables support.

### TLS Interception (MITM)

- TLS is passed through by default and is **intercepted only for hosts listed
  in `mitm_hosts`**.
- MITM requires a CA certificate/key pair (`mitm_ca_cert`, `mitm_ca_key`).
- Lightrail generates a leaf certificate per SNI host signed by the CA.
- Clients must trust the configured CA to avoid certificate warnings.
- Schema validation, response schema validation, masking, MCP policy, rate
  limiting, and scoped secret injection are applied after TLS termination,
  before re-encrypting to the upstream. Intercepted connections offer `h2`
  and `http/1.1` over ALPN and use the same inspection pipeline for either
  protocol.
- The upstream TLS connection verifies the server certificate against the
  system roots or `upstream_tls.ca_cert` (verification defaults on), supports
  client certificates (`client_cert`/`client_key`) for mTLS and a minimum of
  TLS 1.2/1.3, uses the requested host or configured `server_name` as SNI, and
  offers `h2` and `http/1.1`. Verification or handshake failure returns
  `upstream_tls_failed`; failure to establish or read an upstream response is
  rejected rather than forwarded uninspected.
- TLS hosts with schema, response schema, masking, request match, MCP policy,
  rate-limit, or secret requirements are rejected if they are not listed in
  `mitm_hosts`; raw TCP rules with such requirements are likewise rejected.

### Configuration

- Configuration is strictly validated at startup (`lightrail-sidecar --validate --config …` runs the same checks pre-deploy).
- Zero rules means deny-all — no egress is permitted without a matching rule.
- `inject.env` and `inject.metadata` are rejected for outbound HTTP.
- Kubernetes provider is namespace-scoped: bindings can only read secrets in
  the configured namespace.
- Config hot reload parses and validates the full candidate config before
  atomically swapping the data plane; invalid reloads are rejected and logged
  while the existing generation keeps serving. Listener/throughput/provider
  changes require an explicit restart.
- Secret TTL refresh is single-flight with a bounded `stale_ttl` grace window;
  dynamic lease renewals run in the background and a failed renewal drops or
  expires the cached credential. Audit logs record binding names, hosts, and
  trace IDs, never secret values.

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
