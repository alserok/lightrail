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
  <img src="https://img.shields.io/badge/protocol-HTTP%2F1.x%20%26%20HTTP%2F2-blue" alt="HTTP/1.x and HTTP/2">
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
  card, SSN, phone, IP, JWT, API key). Masking runs before secret injection
  and before cache storage, so brokered credentials are never redacted and
  cached responses are already masked.
- **Streams LLM responses.** SSE (`text/event-stream`) and NDJSON/JSONL
  responses relay incrementally (HTTP/1.1 chunks or HTTP/2 DATA frames) with
  `max_response_bytes` still bounding the stream; response body masking
  buffers within that bound, and streams are never cached.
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
    D -- no --> E[403 egress_denied]
    D -- yes --> F[mask request]
    F --> G[inject secrets]
    G -- unavailable --> H[502 secret_resolution_failed]
    G --> I[validate JSON Schema]
    I -- invalid --> J[403 schema_validation_failed]
    I -- valid --> K{cache lookup}
    K -- hit --> L[serve cached response]
    K -- miss --> M[upstream dial / TLS]
    M --> N[mask response]
    N --> O[store 2xx in cache<br/>when cache_ttl is set]
    O --> P[write response to client]
    N --> P
    L --> P
    C --> Q[OpenTelemetry traces & metrics]
```

Streaming SSE/NDJSON responses without response body masking take an
incremental path instead of the cache/store path. TLS passes through untouched
unless a host is listed in `mitm_hosts`, so most egress stays end-to-end
encrypted.

## Quick start

**Requirements:** Go 1.27+ (with the default `GOTOOLCHAIN`, Go fetches the
matching toolchain for you) and Linux for transparent interception — a pod, a
VM, or a container.

Lightrail ships as a **single binary** — no separate CLI. It runs as the
transparent sidecar by default; the offline operations are flags on the same
binary, so the container image is all you ever deploy:

```bash
# Validate a config with the exact checks startup enforces
go run ./cmd/lightrail-sidecar --validate --config examples/configs/config.yaml

# Same thing through the published image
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
configs, a deny-all starter, and a self-contained Docker Compose stack for a
[real LangChain + LangGraph + MCP agent](examples/agent-docker/): `ChatOpenAI`
over TLS interception, `ChatOllama`, `langchain-mcp-adapters` talking real MCP
Streamable HTTP to an official-SDK MCP server, Vault-brokered secrets, and
Redis response caching behind a transparent sidecar the agent knows nothing
about, with SSE/NDJSON streaming. Its self-checks also exercise response
schemas, per-tenant rate limits, gzip decoding, incremental stream masking,
DNS/SSRF destination policy, MCP tool policy, upstream mTLS, audit logging,
and the Prometheus endpoint.

## Deploy

Published images live at `ghcr.io/alserok/lightrail` (multi-arch:
`linux/amd64`, `linux/arm64`). Every push to a `release/*` branch publishes the
branch suffix as the tag — `release/beta-0.0.1` produces `:beta-0.0.1` and
`:latest`.

```bash
docker pull ghcr.io/alserok/lightrail:latest

# Real LangChain + LangGraph + MCP agent: ChatOpenAI over intercepted TLS,
# ChatOllama, explicit LangGraph StateGraph, langchain-mcp-adapters -> MCP,
# Vault secrets, Redis caching, SSE/NDJSON streaming, deny-by-default
docker compose -f examples/agent-docker/docker-compose.yml up --build

# Same real LangChain/LangGraph/MCP stack on Kubernetes (Vault + Redis + sidecar).
# Build/load the local images first; see examples/agent-k8s/README.md.
kubectl apply -k examples/agent-k8s
```

The Kubernetes example's image build/load steps and pod details are in
[`examples/agent-k8s/README.md`](examples/agent-k8s/README.md); manual
sidecar injection and RBAC are covered in [docs/kubernetes.md](docs/kubernetes.md).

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

Works today: transparent Linux capture (IPv4 and IPv6 `SO_ORIGINAL_DST`),
SNI-based TLS matching (MITM only for hosts you configure), HTTP/1.x and
HTTP/2 request parsing (h2c prior knowledge and TLS ALPN through MITM),
destination binding/SSRF protection, verified upstream TLS with mTLS,
request-scoped matching and secret bindings, per-tenant rate limits,
JSON-RPC/MCP tool policy, request and response JSON Schema validation,
masking (including incremental line-based SSE/NDJSON streaming masking and
gzip/deflate/br/zstd decoding), incremental SSE/NDJSON streaming over
HTTP/1.1 or HTTP/2, upstream HTTP/2 over TLS when negotiated, secret
brokering with TTL/stale/single-flight refresh and dynamic lease renewal,
DNS name policy with an optional policy-aware DNS proxy, response caching,
structured audit logging, hot reload, offline `--simulate` policy dry-run,
OpenTelemetry tracing and metrics, and manual Kubernetes injection/examples.

**Not yet implemented:** gRPC, SQL, WebSocket; there is no Kubernetes
operator or mutating webhook — injection is manual/kustomize-based.

## Security

- Secret values never appear in configuration; only references do.
- Injection is fail-closed: a missing or empty secret blocks the request.
- Destination binding and SSRF checks are fail-closed by default for parsed
  configs; metadata/link-local addresses require explicit allow flags and
  upstream TLS verification is on by default with optional mTLS.
- Request masking runs before secret injection; response schema validation and
  response masking run before cache storage and client delivery, so invalid
  bodies are refused and cached entries are already redacted.
- Secrets are redacted from structured logs.
- Config is strictly validated at startup (`lightrail-sidecar --validate --config …` runs the same checks pre-deploy).
- `--install-redirect` is a one-shot privileged step (root/`NET_ADMIN`, pure-Go
  nftables); the sidecar itself runs unprivileged as uid `65532`.
- One binary, no control plane — configuration travels through GitOps/CI.

See [SECURITY.md](SECURITY.md) for the full model and threat notes.

## License

Apache 2.0 — see [LICENSE](./LICENSE).
