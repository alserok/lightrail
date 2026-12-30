# Metrics

OpenTelemetry metrics. Disabled when the `metrics` block is omitted, and a
config that asks for metrics must name at least one exporter:

```yaml
metrics:
  service_name: lightrail       # identifies this sidecar (default: lightrail)
  otlp_endpoint: otel-collector:4317   # OTLP/gRPC push
  insecure: true                # disable TLS on the OTLP connection
  interval: 15s                 # push interval (default: 15s)
  headers:                      # attached to every export request
    x-tenant: production
  prometheus_port: 9090         # optional pull endpoint
  prometheus_path: /metrics     # default: /metrics
  include_runtime: true         # Go runtime metrics (default: true)
```

`otlp_endpoint` and `prometheus_port` can be used together: both read from one
SDK pipeline, so a pushed and a scraped value are always identical.

`prometheus_port` must differ from the egress listener `port` — the listener is
not an HTTP server, so sharing the port would fail at startup anyway.

## Export paths

- **OTLP/gRPC push** (`otlp_endpoint`) — periodic export every `interval`,
  suitable for a collector sidecar or gateway. Shutdown flushes pending
  points.
- **Prometheus scrape** (`prometheus_port`) — a plain HTTP endpoint serving the
  OpenTelemetry Prometheus exporter. The default path is `/metrics`; set
  `prometheus_path` to move it (e.g. `/internal/metrics`). No auth is served
  here, so keep the port off public exposure.

## Metrics

| Name | Kind | Attributes | Meaning |
|---|---|---|---|
| `lightrail.requests` | counter | `host`, `method`, `result` | Inspected egress requests |
| `lightrail.request.duration` | histogram (s) | `host`, `result` | Time to fully handle a request |
| `lightrail.request.body.size` | histogram (By) | `host` | Request body after masking + injection |
| `lightrail.response.body.size` | histogram (By) | `host` | Response body written to the client |
| `lightrail.connections` | counter | `protocol` | Accepted connections by detected protocol |
| `lightrail.connections.active` | up-down counter | — | Connections currently being handled |
| `lightrail.cache.lookups` | counter | `host`, `outcome` | Cache lookups: `hit`, `miss`, `error` |
| `lightrail.policy.failures` | counter | `host`, `stage` | Requests rejected by a policy stage |
| `lightrail.upstream.responses` | counter | `host`, `status_class` | Responses by status class (`1xx`…`5xx`, `unknown`), including cached hits |
| `lightrail.build.info` | counter | `version` | Build metadata, incremented once |

### `result` values

| Value | Meaning |
|---|---|
| `allowed` | Forwarded upstream successfully |
| `cached` | Served from the response cache |
| `passthrough` | Relayed without inspection |
| `denied` | No rule matched the destination (including request `match` constraints) |
| `schema_failed` | Request body failed JSON Schema validation |
| `response_schema_failed` | Upstream response failed `response_schema` validation |
| `too_large` | Body over `max_request_bytes` or `max_response_bytes` |
| `invalid_request` | Malformed request, undecodable compressed body, or unreadable body |
| `destination_denied` | Destination binding/SSRF or DNS policy denied the request |
| `rate_limited` | Per-rule token bucket rejected the request |
| `tool_denied` | MCP/JSON-RPC method or tool rejected by `mcp_policy` |
| `secret_failed` | Secret resolution or injection blocked the request |
| `mask_failed` | Masking could not be applied |
| `upstream_failed` | Dial/write/read of upstream failed, including upstream TLS verification/mTLS and corrupt response decoding |
| `unsupported` | Protocol cannot satisfy the rule (for example non-intercepted TLS or raw TCP where inspection/masking is required) |

`stage` on `lightrail.policy.failures` uses the same vocabulary, so a dashboard
can attribute every rejection to the stage that produced it. The same outcomes
are recorded by `audit.enabled` request-outcome log records (see
[Configuration](configuration.md#audit-and-metrics)).

HTTP/2 requests (cleartext h2c and h2 negotiated after TLS interception) use
the same request, policy, cache, and upstream metrics as HTTP/1.x. The
`protocol` attribute on `lightrail.connections` is `tls`, `http`, `http2`
(h2c), or `raw`.

### Prometheus translation

The Prometheus exporter translates OTel names to Prometheus conventions: dots
become underscores and unit suffixes are appended, so `lightrail.requests`
appears as `lightrail_requests_total`, `lightrail.request.duration` as
`lightrail_request_duration_seconds`, and `lightrail.build.info` as
`lightrail_build_info_total`.

## Runtime metrics

`include_runtime` (default `true`) exports Go runtime metrics — goroutines,
GC, heap, allocations — through the same pipeline. Set it to `false` if you
only want Lightrail's own signals.

## See also

- [Tracing](tracing.md)
- [Configuration](configuration.md)
