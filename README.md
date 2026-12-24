<p align="center">
  <h1 align="center">Lightrail</h1>
  <p align="center">
    <b>The network boundary for AI agents.</b><br/>
    Allowlist every outbound connection, broker secrets at request time, validate
    and redact every payload — one static binary, no control plane.
  </p>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/configuration.md">Configuration</a> ·
  <a href="docs/secret-providers.md">Secrets</a> ·
  <a href="docs/architecture.md">Architecture</a> ·
  <a href="SECURITY.md">Security</a>
</p>

<p align="center">
  <a href="https://github.com/alserok/lightrail/releases"><img src="https://img.shields.io/github/v/release/alserok/lightrail?display_name=tag&color=blue" alt="Latest Release"></a>
  <a href="https://github.com/alserok/lightrail/stargazers"><img src="https://img.shields.io/github/stars/alserok/lightrail?style=flat" alt="GitHub Stars"></a>
  <a href="https://github.com/alserok/lightrail/commits"><img src="https://img.shields.io/github/last-commit/alserok/lightrail" alt="Last Commit"></a>
  <img src="https://img.shields.io/github/go-mod/go-version/alserok/lightrail" alt="Go Version">
  <img src="https://img.shields.io/github/license/alserok/lightrail" alt="License">
  <img src="https://img.shields.io/badge/security-govulncheck-blue" alt="Govulncheck">
  <img src="https://img.shields.io/badge/container-Docker-2496ED?logo=docker" alt="Docker">
  <img src="https://img.shields.io/badge/Kubernetes-sidecar-326CE5?logo=kubernetes" alt="Kubernetes">
  <img src="https://img.shields.io/badge/protocol-HTTP%2F1.x-blue" alt="HTTP/1.x">
</p>

---

## The problem

An AI agent will happily:

- send your API key to a domain it hallucinated,
- post credentials in a JSON body nobody ever inspected,
- leak PII to a third-party tool because a prompt told it to.

You cannot fix this inside the application — **the agent writes its own
requests.** The only place left to govern them is the network boundary, and
today that means standing up Envoy or Istio, or bolting on a proxy that has no
idea what a JSON-RPC envelope is.

## What Lightrail does

Lightrail runs as a sidecar in the same network namespace and captures
outbound TCP transparently — **no Envoy, no Istio, no changes to your app or
your agent.** For every connection it:

- **Allowlists egress.** Rules match on host or TLS SNI — `exact`, `wildcard`,
  or `regexp`. No match means denied, and an empty config denies everything.
- **Brokers secrets.** References like `vault://…` or `aws-sm://…` are resolved
  at request time and injected into a header, a query param, or a JSON body
  path. The value never lands in your config, your logs, or the agent's prompt.
- **Validates payloads.** The entire request body against JSON Schema —
  JSON-RPC and MCP envelopes included.
- **Redacts PII** on the way out and on the way back: headers, query params,
  JSON paths, custom regexes, and seven built-in detectors (email, credit
  card, SSN, phone, IP, JWT, API key).
- **Caches responses** per rule — in-process, Redis, or embedded on-disk.
- **Traces everything** over OpenTelemetry, with stable JSON error codes you
  can alert on.

**It fails closed.** An unmatched destination, a missing secret, or a payload
it cannot inspect is refused — never forwarded.

## How it works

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

TLS passes through untouched unless a host is listed in `mitm_hosts`, so most
egress stays end-to-end encrypted.

## Quick start

**Requirements:** Go 1.27+ (with the default `GOTOOLCHAIN`, Go fetches the
matching toolchain for you) and a Linux environment for transparent
interception — a pod, a VM, a container, or WSL2. On macOS and Windows, run it
through Docker.

Lightrail ships as a **single binary** — no separate CLI. It runs as the
transparent sidecar by default; the offline operations are flags on the same
binary, so the container image is all you ever deploy:

```bash
# Validate a config with the exact checks startup enforces
go run ./cmd/lightrail-sidecar --validate --config examples/configs/config.yaml

# Same thing through the published image, works from any OS
docker run --rm -v "${PWD}/examples/configs/config.yaml:/c.yaml:ro" \
  ghcr.io/alserok/lightrail:latest --validate --config /c.yaml

# Seal secrets for the encrypted-file provider (key via env or file)
echo '{"api-token":"plaintext"}' | go run ./cmd/lightrail-sidecar \
  --seal --key-env LIGHTRAIL_FILE_KEY > secrets.enc.json
```

Your first rule is a few lines:

```yaml
port: 15001
throughput:
  max_concurrent_connections: 64

rules:
  - endpoint:
      type: exact
      value: api.openai.com
    rule:
      upstream_timeout: 30s
      schema:
        type: object
        required: [model, messages]
```

Everything else is optional. [`examples/`](examples/) ships ready-to-validate
configs for every secret provider, a deny-all starter, and full Docker Compose
and Kubernetes stacks — including an [agent demo](examples/docker/) with a
mock Ollama-compatible LLM, MCP and curl tools, Vault-brokered secrets, and
Redis caching behind a transparent sidecar the agent knows nothing about.

## Deploy

Published images live at `ghcr.io/alserok/lightrail` (multi-arch:
`linux/amd64`, `linux/arm64`). Every push to a `release/*` branch publishes the
branch suffix as the tag — `release/beta-0.0.1` produces `:beta-0.0.1` and
`:latest`.

```bash
docker pull ghcr.io/alserok/lightrail:latest

# AI agent with a mock Ollama-compatible LLM + MCP + curl tools, Vault secrets
# and Redis caching, behind a transparent sidecar (the agent has no idea any of it exists)
docker compose -f examples/docker/docker-compose.yml up

# Same agent demo on Kubernetes: mock LLM + MCP + Vault + Redis + sidecar
kubectl apply -f examples/kubernetes/agent/

# Kubernetes — minimal manual sidecar injection, no webhook or operator
kubectl apply -f examples/kubernetes/serviceaccount.yaml
kubectl apply -f examples/kubernetes/configmap.yaml
kubectl apply -f examples/kubernetes/deployment.yaml
```

The pod spec and RBAC are in [docs/kubernetes.md](docs/kubernetes.md).

## Documentation

| Guide | Covers |
|---|---|
| [Configuration](docs/configuration.md) | Config file, rule shape, TLS interception, error codes |
| [Masking](docs/masking.md) | Redaction targets, strategies, fail-closed rules |
| [Response caching](docs/caching.md) | Backends, cache keys, failure behaviour |
| [Secret providers](docs/secret-providers.md) | Reference schemes and injection targets |
| [Tracing](docs/tracing.md) | OpenTelemetry OTLP export |
| [Metrics](docs/metrics.md) | OpenTelemetry OTLP push and Prometheus scrape |
| [Architecture](docs/architecture.md) | Data path and design decisions |
| [Kubernetes](docs/kubernetes.md) | Manual sidecar injection |
| [SECURITY.md](SECURITY.md) | Threat model and security notes |

## Status

Works today: transparent Linux capture, SNI-based TLS matching (MITM only for
hosts you configure), HTTP/1.x request parsing with JSON Schema validation,
secret brokering, masking, response caching, OpenTelemetry tracing and
metrics, and manual Kubernetes injection.

**Not yet implemented:** HTTP/2, gRPC, SQL, WebSocket.

## Security

- Secret values never appear in configuration; only references do.
- Injection is fail-closed: a missing or empty secret blocks the request.
- Secrets are redacted from structured logs.
- Config is strictly validated at startup (`lightrail-sidecar --validate --config …` runs the same checks pre-deploy).
- One binary, no control plane — configuration travels through GitOps/CI.

See [SECURITY.md](SECURITY.md) for the full model and threat notes.

## License

Apache 2.0 — see [LICENSE](./LICENSE).
