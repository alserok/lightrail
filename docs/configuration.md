# Configuration

Configuration is a single YAML file. Zero rules validates fine and denies all
egress (deny-by-default).

```yaml
# examples/config.yaml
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
| `port` | int | yes | Listener port |
| `log_level` | string | no | `debug`, `info`, `warn`, `error` |
| `throughput` | object | no | Concurrency limits (`max_concurrent_connections`; defaults apply when omitted) |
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

### TLS interception (`mitm_hosts`)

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
the upstream. Clients must trust the configured CA.

TLS connections that match a schema rule, a secret binding, or a masking rule
but are **not** in `mitm_hosts` are rejected, because their bodies cannot be
inspected without interception.

## Error codes

Lightrail returns stable JSON errors with the appropriate HTTP status:

| Code | Status | Meaning |
|---|---|---|
| `invalid_request` | 400 | Malformed HTTP request, or a body that cannot be masked as configured |
| `request_too_large` | 413 | Body exceeds `max_request_bytes` |
| `schema_validation_failed` | 403 | Body failed JSON Schema validation |
| `egress_denied` | 403 | No rule matched the destination |
| `upstream` | 502 | Upstream connection/response failure, including response body exceeding `max_response_bytes` or a response that cannot be masked |

## See also

- [Masking](masking.md)
- [Response caching](caching.md)
- [Secret providers](secret-providers.md)
- [Tracing](tracing.md)
- [Metrics](metrics.md)
