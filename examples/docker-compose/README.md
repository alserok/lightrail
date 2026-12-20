# Lightrail Docker Compose example

This example runs Lightrail as a transparent egress sidecar next to a sample
application using Docker Compose.

## How it works

- The **app** container makes outbound HTTP requests to `http://lightrail:15001`.
- The **lightrail** container listens on port `15001`, matches requests against
  configured rules, brokers secrets, validates bodies, and forwards upstream.
- No netfilter/iptables redirect is used in this compose example — the app
  connects directly to Lightrail's listener. For transparent interception
  (`SO_ORIGINAL_DST` / netfilter redirect), run Lightrail inside the target
  pod or network namespace (see the Kubernetes example).

## Prerequisites

- Docker Compose v2
- Go (to build the Lightrail binary) or a pre-built image

## Build and run

```bash
# Build Lightrail
docker build -t lightrail:latest -f examples/docker-compose/Dockerfile .

# Start the stack
docker compose -f examples/docker-compose/docker-compose.yml up --build
```

## Test egress

From another terminal, send a request through Lightrail:

```bash
curl -X POST http://localhost:15001 \
  -H "Content-Type: application/json" \
  -d @examples/input-mcp.json
```

Lightrail validates the body against the rule's JSON Schema and forwards to the
upstream if allowed. Requests to endpoints without a matching rule are denied.

## Files

| File | Purpose |
|------|---------|
| `docker-compose.yml` | Service definitions (app + lightrail) |
| `Dockerfile` | Builds the Lightrail sidecar binary |
| `config.yaml` | Lightrail configuration (rules, providers, tracing) |
| `README.md` | This file |

## Notes

- Secrets are configured as references only — never place secret values in
  `config.yaml`.
- Provider credentials (Vault token, cloud workload identity, etc.) must be
  supplied through each provider's standard runtime mechanism.
- For TLS MITM, add `mitm_hosts`, `mitm_ca_cert`, and `mitm_ca_key` to the
  rule and mount the CA files into the container.
