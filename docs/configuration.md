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
- Matching is first-match-wins against the HTTP Host / TLS SNI.
- `schema` validates the full JSON body (JSON-RPC/MCP envelope included).
- A missing or empty `schema` means no body validation for that endpoint.
- `cache_ttl` caches upstream responses for this rule. See
  [Response caching](caching.md). `0` (the default) disables caching.
- `masking` redacts request and response data. See [Masking](masking.md).
- `mitm_hosts`, `mitm_ca_cert`, and `mitm_ca_key` enable TLS interception for
  listed hosts. See [TLS interception](#tls-interception-mitm_hosts).

## Request pipeline

For a request that matches a rule, stages run in this order:

1. **Request masking** — headers, query parameters, and/or body are masked. It
   runs before secret injection so brokered secrets are never redacted.
2. **Secret injection** — matching bindings resolve and inject credentials.
   Missing, empty, or failed secrets reject the request with
   `secret_resolution_failed`.
3. **JSON Schema validation** — the body (after masking and injection) is
   validated when the rule configures `schema`.
4. **Cache lookup** — for cacheable methods (`GET`/`HEAD`) on rules with
   `cache_ttl`, a cached 2xx response is served to the client without dialing
   upstream.
5. **Upstream forward** — the request is dialed, written, and the response is
   read (TLS upstream for intercepted HTTPS, with the requested host as SNI).
6. **Response masking and caching** — buffered responses are masked before
   they are stored in the cache and before they are written to the client.
   Streaming responses without response body masking are relayed incrementally
   and never cached; streaming responses with body masking are buffered up to
   `max_response_bytes`, masked, and also never cached.

Policy-stage failures at any of these steps return a stable
[error code](#error-codes); nothing is forwarded unvalidated or unmasked.
Response-cache backend failures fail open (logged and treated as a miss or
dropped store) as described in [Response caching](caching.md).

## Streaming responses

Responses whose media type is a stream are relayed to the client as HTTP/1.1
chunked encoding as soon as upstream headers and chunks arrive, instead of
being buffered up to `max_response_bytes`. This is what LLM token streams need:

- `text/event-stream` (OpenAI-compatible SSE, streamable MCP responses)
- `application/x-ndjson` (and `application/ndjson`, `application/jsonl`,
  `application/x-jsonlines`, `application/x-json-stream` — Ollama and similar)

Behaviour and limits:

- The connection is closed after the response (`Connection: close`) and
  inspected connections carry one request each; pooled HTTP clients (httpx,
  requests, the OpenAI SDK) reconnect automatically. Setting
  `Connection: close` also avoids ambiguity if a client would otherwise reuse a
  connection the sidecar closes.
- `max_response_bytes` still bounds the stream. Exceeding it aborts the stream
  without a clean chunked terminator, so the client sees a truncated response
  rather than accepting a silently shortened body.
- Streaming responses are **never cached**, even if `cache_ttl` is set.
- With no response body masking (or only header masking), streaming stays
  incremental. If a rule configures response **body** masking (`json_paths`,
  `patterns`, or `pii`), the body is buffered (up to `max_response_bytes`), then
  masked event-by-event for SSE `data:` payloads and line-by-line for NDJSON,
  and forwarded — masking is never skipped just to preserve streaming.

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
the upstream (using the requested hostname as upstream SNI). Intercepted
connections negotiate **HTTP/1.1 only** over ALPN, even when the client offers
`h2`, because request inspection operates on HTTP/1.x.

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

TLS connections that match a schema rule, a secret binding, or a masking rule
but are **not** in `mitm_hosts` are rejected, because their bodies cannot be
inspected without interception.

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

## Error codes

Lightrail returns stable JSON errors with the appropriate HTTP status:

| Code | Status | Meaning |
|---|---|---|
| `invalid_request` | 400 | Malformed HTTP request, unreadable request body, or a request body that cannot be masked as configured (compressed body, invalid JSON for `json_paths`, or masking failure) |
| `request_too_large` | 413 | Body exceeds `max_request_bytes` |
| `schema_validation_failed` | 403 | Body failed JSON Schema validation |
| `egress_denied` | 403 | No rule matched the destination |
| `secret_resolution_failed` | 502 | A configured secret could not be resolved or injected (missing/empty value or provider failure); the request is not forwarded |
| `upstream_unreachable` | 502 | Could not connect to the upstream |
| `upstream_write_failed` | 502 | Could not write the request to the upstream |
| `upstream_response_failed` | 502 | Could not read or parse the upstream response |
| `upstream` | 502 | Upstream response exceeded `max_response_bytes` or could not be masked |

## See also

- [Masking](masking.md)
- [Response caching](caching.md)
- [Secret providers](secret-providers.md)
- [Tracing](tracing.md)
- [Metrics](metrics.md)
