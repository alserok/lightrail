# Configuration

Configuration is a single YAML file. Zero rules validates fine and denies all
egress (deny-by-default).

```yaml
# examples/configs/config.yaml
port: 15001
log_level: info
throughput:
  max_concurrent_connections: 256

rules:
  - endpoint:
      type: exact        # exact | wildcard | regexp
      value: mcp.example.com
    rule:
      upstream_timeout: 30s
      max_request_bytes: 1048576
      max_response_bytes: 8388608
      schema:
        type: object
        required: [jsonrpc, method]
        properties:
          jsonrpc:
            const: "2.0"
          method:
            type: string

# No providers ⇒ no secrets can be injected (fail-closed).
secrets_provider: []

# Optional tracing.
# tracing:
#   service_name: lightrail
#   otlp_endpoint: otel-collector:4317
#   insecure: true
#   headers: {}
#   sample_ratio: 0.1

# Optional metrics. At least one exporter is required when the block is set.
# metrics:
#   otlp_endpoint: otel-collector:4317
#   insecure: true
#   prometheus_port: 9090
```

Validate before deploying - the parser is strict, so unknown fields are
errors rather than silent typos:

```bash
go run ./cmd/lightrail-sidecar --validate --config examples/configs/config.yaml
```

## Top-level fields

| Field | Type | Required | Description |
|---|---|---|---|
| `port` | int | no | Listener port (default `15001`) |
| `log_level` | string | no | `debug`, `info` (default), `warn`, `error` |
| `throughput` | object | no | Concurrency limits (`max_concurrent_connections`, default `1024`) |
| `rules` | list | no | Routing/validation rules (empty = deny all) |
| `secrets_provider` | list | no | Secret backend entries |
| `tracing` | object | no | OpenTelemetry OTLP config |
| `metrics` | object | no | OpenTelemetry metrics (OTLP push and/or Prometheus scrape) |
| `cache` | object | no | Response cache backend (defaults to `inmem`) |
| `dns` | object | no | DNS name policy, private-answer blocking, query logging, and optional policy-aware DNS proxy |
| `audit` | object | no | `enabled: true` emits structured per-request and per-secret-injection audit logs |

## Rule shape

```yaml
rules:
  - endpoint:
      type: exact
      value: api.example.com
    rule:
      upstream_timeout: 30s
      max_request_bytes: 1048576
      max_response_bytes: 8388608
      cache_ttl: 60s
      masking:
        - name: redact-pii
          headers: ["X-User-SSN"]
          json_paths: ["params.ssn", "result.items.*.email"]
          pii: [email, credit_card]
      schema: <JSON Schema document>
```

- `type`: `exact`, `wildcard`, or `regexp`. Omitted `type` defaults to `exact`.
- Matching is first-match-wins against the HTTP Host / TLS SNI. A rule may
  also carry a top-level `match` block (`methods`, `paths`, wildcard
  `headers`, and `query` values) to refine it; the first rule whose endpoint
  **and** request match succeed wins.
- `schema` validates the full JSON request body (JSON-RPC/MCP envelope
  included). `response_schema` validates the complete upstream response body
  before response masking, caching, or delivery.
- A missing or empty `schema` means no body validation for that endpoint.
- `mcp_policy` adds semantic JSON-RPC policy: `allowed_methods`,
  `allowed_tools`, and `denied_tools` (deny wins). It applies to `tools/call`
  `params.name` and runs after request schema validation.
- `cache_ttl` caches upstream responses for this rule. See
  [Response caching](caching.md). `0` (the default) disables caching.
- `masking` redacts request and response data. See [Masking](masking.md).
- `mitm_hosts`, `mitm_ca_cert`, and `mitm_ca_key` enable TLS interception for
  listed hosts. See [TLS interception](#tls-interception-mitm_hosts).
- `destination_policy` binds the original destination IP to the resolved
  addresses of the matched host and blocks SSRF destinations. Parsed YAML
  always defaults to enforcement enabled: private (`10/8`, `172.16/12`,
  `192.168/16`, CGNAT), loopback, link-local, metadata, unspecified, and
  multicast addresses are refused unless explicitly allowed. Use
  `allow_private_networks: true`, `allow_loopback: true`,
  `allow_link_local: true`, `allowed_cidrs`, `denied_cidrs`, or
  `resolve_hostname: false` for local/cluster targets.
- `upstream_tls` controls intercepted upstream TLS: `verify` (default `true`),
  `ca_cert`, `client_cert`/`client_key` for mTLS, `server_name`, and
  `min_version` (`1.2` default or `1.3`). Verification failures return
  `upstream_tls_failed`.
- `rate_limit` applies a token bucket: `requests_per_second`, `burst`, and
  optional `identity_header` to partition buckets per tenant/agent. Rejected
  requests return `429 rate_limited`.
- Every parsed rule defaults to fail-closed destination binding and verified
  upstream TLS. Programmatic rules without a policy keep legacy bypass
  behavior only for backwards-compatible tests/embedding.

Example request-scoped rule:

```yaml
rules:
  - endpoint: { type: exact, value: api.example.com }
    match:
      methods: [POST]
      paths: ["/v1/*"]
      headers: { X-Tenant: "acme" }
      query: { mode: write }
    rule:
      destination_policy:
        allow_private_networks: true
      upstream_tls:
        client_cert: /etc/lightrail/certs/client.crt
        client_key: /etc/lightrail/certs/client.key
      rate_limit:
        requests_per_second: 20
        burst: 40
        identity_header: X-Tenant
      response_schema:
        type: object
        required: [id]
```

## Request pipeline

HTTP/1.x, cleartext HTTP/2 with prior knowledge (h2c), and HTTP/2 negotiated
via ALPN after TLS interception all run the same pipeline below.

For a request that matches a rule, stages run in this order:

1. **Destination binding / SSRF policy** — the original destination IP must
   be one of the addresses resolved for the matched host and must satisfy the
   policy CIDR/private/metadata rules. DNS policy checks run here too.
2. **Per-rule rate limit** — the token bucket (optionally keyed by
   `identity_header`) rejects excess requests with `429 rate_limited`.
3. **Compressed request decoding** — when a stage needs to inspect the body,
   gzip/x-gzip, deflate, br, and zstd bodies are decoded (bounded by
   `max_request_bytes`) and forwarded uncompressed with `Content-Encoding`
   removed. Invalid or oversized compressed bodies are rejected.
4. **Request masking** — headers, query parameters, and/or body are masked. It
   runs before secret injection so brokered secrets are never redacted.
5. **Secret injection** — matching bindings resolve and inject credentials.
   Missing, empty, or failed secrets reject the request with
   `secret_resolution_failed`. Bindings with a `match` block only apply to
   matching method/path/header/query requests.
6. **JSON Schema validation** — the body (after masking and injection) is
   validated when the rule configures `schema`.
7. **MCP/tool policy** — `mcp_policy` rejects disallowed JSON-RPC methods and
   tools with `403 tool_denied`.
8. **Cache lookup** — for cacheable methods (`GET`/`HEAD`) on rules with
   `cache_ttl`, a cached 2xx response is served to the client without dialing
   upstream.
9. **Upstream forward** — the request is dialed, written, and the response is
   read (TLS upstream for intercepted HTTPS, with certificate verification,
   optional mTLS, and the requested host or configured `server_name` as SNI).
10. **Response decoding and schema validation** — compressed gzip/deflate/br/
    zstd response bodies are decoded when a response schema or response body
    masking needs plaintext. `response_schema` is validated on the complete
    body before anything is masked, cached, or delivered.
11. **Response masking and caching** — responses are masked before they are
    stored in the cache and before they are written to the client. Streams are
    never cached.

Policy-stage failures at any of these steps return a stable
[error code](#error-codes); nothing is forwarded unvalidated or unmasked.
Response-cache backend failures fail open (logged and treated as a miss or
dropped store) as described in [Response caching](caching.md).

## Streaming responses

Responses whose media type is a stream are relayed to the client incrementally
as soon as upstream headers and chunks arrive, instead of being buffered up to
`max_response_bytes`. This is what LLM token streams need:

- `text/event-stream` (OpenAI-compatible SSE, streamable MCP responses)
- `application/x-ndjson` (and `application/ndjson`, `application/jsonl`,
  `application/x-jsonlines`, `application/x-json-stream` — Ollama and similar)

Behaviour and limits:

- Over **HTTP/1.1**, chunks are forwarded with chunked encoding and
  `Connection: close`. Inspected connections carry one request each; pooled
  HTTP clients (httpx, requests, the OpenAI SDK) reconnect automatically.
  Setting `Connection: close` also avoids ambiguity if a client would otherwise
  reuse a connection the sidecar closes.
- Over **HTTP/2**, each upstream read is written and flushed as DATA frames on
  the client's stream. Exceeding `max_response_bytes` or losing the upstream
  resets the stream without a clean end, so the client sees a truncated
  response rather than accepting a silently shortened body. The same applies
  to HTTP/1.1, where the connection is closed without the final chunk.
- Streaming responses are **never cached**, even if `cache_ttl` is set.
- Response body masking (`json_paths`, `patterns`, or `pii`) is applied
  incrementally line-by-line as data arrives: SSE `data:` payloads and each
  NDJSON/JSONL line are masked before being flushed, without buffering the
  whole stream. A partially received line is never emitted unmasked.
- If a rule configures **both** `response_schema` and streaming, the body is
  buffered up to `max_response_bytes` so the complete payload can be validated
  before delivery. Compressed streamed responses are decoded incrementally when
  body masking is configured.
- Broad response encodings are supported for inspected bodies/streams: gzip,
  x-gzip, deflate, brotli (`br`), and `zstd`; `Content-Encoding` lists are
  decoded in reverse order. Unsupported or corrupt encodings fail closed with
  `502` rather than forwarding uninspected bytes.

Inbound HTTP/2 request bodies are buffered up to `max_request_bytes`, just like
HTTP/1.x; request masking, secret injection, schema validation, and response
caching use the same pipeline for both protocols. Streaming responses are
never stored in the response cache.

## TLS interception (`mitm_hosts`)

`mitm_hosts` lists hostnames for which TLS should be intercepted (MITM).
Requires `mitm_ca_cert` and `mitm_ca_key` paths to a CA certificate/key pair.
Both files are read and verified when the sidecar starts (not by
`lightrail-sidecar --validate`, which only parses the file), and Lightrail refuses
to start if either is wrong:

- **The certificate must be a CA.** It has to carry the `CA:TRUE` basic
  constraint; a self-signed leaf without it is rejected with
  `configured CA certificate is not marked as a CA`.
- **The key must be PEM PKCS#8 or PKCS#1.** SEC1 EC keys
  (`-----BEGIN EC PRIVATE KEY-----`) are rejected — convert one with
  `openssl pkcs8 -topk8 -nocrypt -in ca.key -out ca.key.pkcs8`.

Lightrail generates a leaf certificate for each SNI host on first use, signs it
with the CA, caches it, and renews it an hour before its 24h validity runs out
— so a process that stays up for days keeps serving valid certificates. It then
terminates TLS from the client, inspects the HTTP request, and re-encrypts to
the upstream (using the requested hostname as upstream SNI).

Intercepted connections offer `h2` and `http/1.1` via ALPN. When the client
negotiates `h2`, requests are inspected and forwarded over the HTTP/2 path;
clients that select `http/1.1` keep the HTTP/1.x path. For the re-encrypted
upstream connection, Lightrail also offers `h2` and `http/1.1`: it forwards
with HTTP/2 when the upstream selects `h2` and falls back to HTTP/1.1
otherwise. Inbound HTTP/2 is also accepted in cleartext with prior knowledge
(h2c).

Clients must trust the configured CA. Most SDKs read it from standard
environment variables, which is the only client-side change needed for a
MITM'd host:

| Client | Trust setting |
|---|---|
| Python `httpx` / `openai` SDK, `ssl` default context | `SSL_CERT_FILE=/path/to/ca.crt` (or `SSL_CERT_DIR`) |
| Python `requests` | `REQUESTS_CA_BUNDLE=/path/to/ca.crt` |
| `curl` | `CURL_CA_BUNDLE=/path/to/ca.crt` or `--cacert` |
| Node.js | `NODE_EXTRA_CA_CERTS=/path/to/ca.crt` |
| Go | `SSL_CERT_FILE=/path/to/ca.crt` |

TLS connections that match a schema rule, a response schema, a request
`match`, an `mcp_policy`, a `rate_limit`, a secret binding, or a masking rule
but are **not** in `mitm_hosts` are rejected, because their requests cannot be
inspected or enforced without interception. Intercepted upstream connections
verify the upstream certificate against the system roots or `upstream_tls.ca_cert`
and support mTLS via `client_cert`/`client_key`; legacy insecure verification is
never used by parsed YAML.

## Transparent redirect: UDP/QUIC and IPv6

The redirect rules are installed by the binary itself, not by a shell script:

```bash
lightrail-sidecar --install-redirect --config /etc/lightrail/config.yaml
```

This is a one-shot privileged step (root or `CAP_NET_ADMIN`) that reads the
listener port from the config, programs the current network namespace, and
exits. It uses pure-Go nftables over netlink
(`github.com/google/nftables`), so the distroless image needs no shell, no
`iptables` binary, and no extra package. The sidecar itself keeps running as
the unprivileged nonroot user (uid `65532`). Re-running the command replaces
the previous `inet lightrail` table, making it idempotent.

The `inet` table covers IPv4 and IPv6 together:

- **TCP**: the sidecar's own sockets (skuid `65532`), loopback, and port 53
  bypass the redirect; every other outbound TCP connection is redirected to the
  configured listener port with `SO_ORIGINAL_DST` preserving the original
  destination.
- **UDP**: the sidecar's own sockets, loopback, and port 53 bypass the filter;
  every other UDP packet is rejected as port-unreachable. This forces
  QUIC/HTTP3-capable clients to fall back to TCP instead of bypassing policy.
  Loopback stays exempt because Docker's embedded DNS DNATs resolver queries to
  a random loopback port before the filter table sees them.

Both address families are supported end to end: `SO_ORIGINAL_DST` handles IPv4
and IPv6 redirected sockets, and the single `inet` nftables table covers both.

## DNS policy and optional DNS proxy

`dns` applies domain policy to destination checks and can run an optional
policy-aware DNS forwarder that the nftables redirect steers client port 53
UDP/TCP traffic to:

```yaml
dns:
  allowed_domains: ["example.com", "*.openai.com"]
  denied_domains: ["metadata.google.internal"]
  block_internal_names: true      # default true
  block_private_answers: true     # default true: blocks DNS rebinding/split-horizon
  log_queries: true
  proxy:
    enabled: true
    listen_port: 1053             # default 1053
    nameservers: ["1.1.1.1:53"]   # default: /etc/resolv.conf, then 1.1.1.1/8.8.8.8
    max_queries_per_minute: 600
    max_txt_queries_per_minute: 60
    max_label_length: 40
```

Deny entries win over allow entries; `*.example.com` matches subdomains and an
entry like `example.com` also covers its subdomains. Single-label and
reserved internal names (`.local`, `.internal`, `.svc.cluster.local` via
internal-name rules, `.localhost`, `.home.arpa`, etc.) are blocked when
`block_internal_names` is enabled. The proxy rejects private/loopback/
link-local/CGNAT answers on allowed names when `block_private_answers` is on,
rate-limits queries per client, and logs/flags high-entropy, overlong, or
deeply nested names as suspected DNS tunneling. When `--install-redirect` sees
`dns.proxy.enabled`, client port 53 traffic is redirected to the proxy; its own
upstream queries run exempt as uid `65532`. Queries that are blocked or look
like tunneling are always logged even when `log_queries` is off.

## Secrets lifecycle

Secret bindings can be scoped with `match` and configured with cache
lifecycle fields:

```yaml
secrets_provider:
  - provider:
      vault: { address: "http://vault:8200", auth: { method: token, token_env: VAULT_TOKEN } }
    bindings:
      - name: tenant-token
        endpoint: { type: exact, value: api.example.com }
        match:
          methods: [POST]
          paths: ["/v1/*"]
          headers: { X-Tenant: acme }
        ref: "vault://secret/data/lightrail/api-token#value"
        inject: { header: Authorization, prefix: "Bearer " }
        ttl: 10m
        refresh_before: 2m
        stale_ttl: 30s
```

- `ttl` caches resolved values; `refresh_before` starts refresh ahead of expiry
  and `stale_ttl` allows serving the last value if a refresh fails within that
  grace window. Concurrent refreshes of one reference are collapsed into a
  single provider call (single-flight).
- Dynamic providers exposing leases (Vault dynamic secrets) return lease
  metadata; renewable leases are renewed in place before expiry and the
  resolver re-fetches if renewal fails.
- `audit.enabled: true` logs each request/outcome and each secret injection by
  binding name (never secret values), including trace/span IDs.

## Operations

### Hot reload

The sidecar polls its config file every 2 seconds and atomically swaps the
compiled validator, masking rules, MITM terminators, policies, rate limiters,
and cache when the content changes. Invalid reloads are rejected and logged
while the previous generation keeps serving. Listener port, concurrency
limits, DNS proxy, and secret-provider configuration changes require a
restart and are logged as such. In-flight requests finish on their old
generation; retired caches are closed on shutdown.

### Offline policy dry-run / simulation

`--simulate` evaluates a hypothetical request against the parsed config
without opening listeners or dialing upstream:

```bash
lightrail-sidecar --config examples/configs/simulate.yaml --simulate <<'JSON'
{
  "host": "127.0.0.1",
  "port": "8080",
  "method": "POST",
  "path": "/mcp",
  "destination": "127.0.0.1:8080",
  "body": {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_weather"}},
  "response_body": {"ok": true}
}
JSON
```

The command prints JSON with `allowed`, the matched `rule_index`/`endpoint`,
a `reason` when denied, and per-stage `checks` (rule match, destination,
request schema, MCP policy, response schema, configured masking/rate limit).
It exits `0` when allowed, `2` when denied, and `1` on invalid input.
`examples/configs/simulate.yaml` is a self-contained policy used by the CI
dry-run checks; the `quality` workflow validates every checked-in example
config and asserts both an allowed and a denied simulated request.

### Audit and metrics

`audit.enabled` adds structured `audit request`, `audit request outcome`, and
`audit secret injected` log records. OpenTelemetry metrics classify policy
outcomes with stable results including `destination_denied`, `rate_limited`,
`tool_denied`, `response_schema_failed`, `schema_failed`, `secret_failed`,
`mask_failed`, `unsupported`, and `upstream_failed`.

### Kubernetes

The example in [`examples/agent-k8s/`](../examples/agent-k8s/) deploys the
agent and transparent sidecar with kustomize. The sidecar reads its ConfigMap
file directly, so policy updates hot-reload when the projected ConfigMap file
changes (or after `kubectl rollout restart` to pick up cert/image changes).
Use `--simulate` in CI or an admission policy check to review policy changes
before rollout; see [Kubernetes](kubernetes.md).

## Error codes

Lightrail returns stable JSON errors with the appropriate HTTP status:

| Code | Status | Meaning |
|---|---|---|
| `invalid_request` | 400 | Malformed HTTP request, unreadable request body, undecodable compressed request body, invalid JSON for `json_paths`, or masking failure |
| `request_too_large` | 413 | Body (or decoded compressed body) exceeds `max_request_bytes` |
| `schema_validation_failed` | 403 | Request body failed JSON Schema validation |
| `tool_denied` | 403 | JSON-RPC/MCP method or tool rejected by `mcp_policy` |
| `destination_denied` | 403 | Original destination or DNS name denied by destination/DNS policy (SSRF/rebinding/internal name/metadata/link-local) |
| `egress_denied` | 403 | No rule matched the destination (including request `match` constraints) |
| `rate_limited` | 429 | Per-rule token bucket rejected the request |
| `secret_resolution_failed` | 502 | A configured secret could not be resolved or injected (missing/empty value or provider failure); the request is not forwarded |
| `upstream_unreachable` | 502 | Could not connect to the upstream |
| `upstream_write_failed` | 502 | Could not write the request to the upstream |
| `upstream_response_failed` | 502 | Could not read or parse the upstream response |
| `upstream_tls_failed` | 502 | Intercepted upstream TLS verification/mTLS failed |
| `response_schema_failed` | 502 | Upstream response failed `response_schema` validation (not cached or delivered) |
| `upstream` | 502 | Upstream response exceeded `max_response_bytes`, could not be decoded, or could not be masked |

## See also

- [Masking](masking.md)
- [Response caching](caching.md)
- [Secret providers](secret-providers.md)
- [Tracing](tracing.md)
- [Metrics](metrics.md)
