# Tracing

OpenTelemetry OTLP/gRPC export. Enable with a reachable collector:

```yaml
tracing:
  service_name: lightrail
  otlp_endpoint: otel-collector:4317
  insecure: true
  headers:
    x-tenant: production
  sample_ratio: 0.1
```

Tracing is disabled when `tracing` is omitted. Shutdown flushes spans on exit.

## See also

- [Configuration](configuration.md)
