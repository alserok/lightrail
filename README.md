<p align="center">
  <h1 align="center">Lightrail</h1>
  <p align="center">
    A transparent egress sidecar for AI agents — structured policy, secret brokering,
    JSON Schema validation, and telemetry. One binary, no control plane.
  </p>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#secret-providers">Secret providers</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security">Security</a> ·
  <a href="#development">Development</a>
</p>

---

Lightrail is a **protocol-aware egress sidecar** for AI agents and LLM workloads.
It runs next to your application (a sidecar, not a control plane) and captures
outbound traffic transparently — no Envoy, no Istio, no application code changes.

For every outbound connection Lightrail:

1. **Matches** the destination against structured YAML rules (host, SNI, wildcard, regexp).
2. **Broker secrets** — resolves references like `vault://...`, `aws-sm://...`, `env://...`
   and injects them into headers, query params, or a dotted JSON body path.
3. **Validates** the request body against JSON Schema (including JSON-RPC/MCP envelopes).
4. **Enforces** deny-by-default — no matching rule means no egress.
5. **Traces** the flow via OpenTelemetry and returns stable JSON error codes.

Secrets never land in configuration files or agent prompts. They are resolved at
egress time from Vault, AWS Secrets Manager, GCP Secret Manager, Azure Key Vault,
Kubernetes Secrets, an encrypted local file, or environment variables.

<a><img src="https://img.shields.io/github/v/release/alserok/lightrail?display_name=tag&color=blue" alt="Latest Release"></a>
<a><img src="https://img.shields.io/github/last-commit/alserok/lightrail" alt="Last Commit"></a>
<a><img src="https://img.shields.io/github/issues/alserok/lightrail" alt="Open Issues"></a>
<a><img src="https://img.shields.io/github/stars/alserok/lightrail?style=flat" alt="GitHub Stars"></a>
<a><img src="https://img.shields.io/github/go-mod/go-version/alserok/lightrail" alt="Go Version"></a>
<a><img src="https://img.shields.io/github/license/alserok/lightrail" alt="License"></a>
<a><img src="https://img.shields.io/codecov/c/github/alserok/lightrail?logo=codecov" alt="Code Coverage"></a>
<a><img src="https://api.securityscorecards.dev/projects/github.com/alserok/lightrail/badge" alt="OpenSSF Scorecard"></a>
<a><img src="https://img.shields.io/badge/security-govulncheck-blue" alt="Govulncheck"></a>
<a><img src="https://img.shields.io/badge/container-Docker-2496ED?logo=docker" alt="Docker"></a>
<a><img src="https://img.shields.io/badge/Kubernetes-sidecar-326CE5?logo=kubernetes" alt="Kubernetes"></a>
<a><img src="https://img.shields.io/badge/observability-OpenTelemetry-000000?logo=opentelemetry" alt="OpenTelemetry"></a>
<a><img src="https://img.shields.io/badge/config-YAML-CB171E?logo=yaml" alt="YAML"></a>
<a><img src="https://img.shields.io/badge/protocol-HTTP%2F1.x-blue" alt="HTTP/1.x"></a>

## What works today

| Capability | Status |
|---|---|
| Transparent egress capture on Linux (`SO_ORIGINAL_DST` / netfilter redirect) | ✅ |
| SNI-based TLS matching without decrypting by default | ✅ |
| TLS MITM interception for configured `mitm_hosts` | ✅ |
| Per-endpoint rules: `exact`, `wildcard`, `regexp` matching | ✅ |
| First-match-wins; no match ⇒ egress denied | ✅ |
| HTTP/1.x request parsing and JSON body validation against JSON Schema | ✅ |
| Secret injection into headers, query params, dotted JSON body paths | ✅ |
| Providers: Vault, AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, K8s Secrets, encrypted file, env | ✅ |
| Fail-closed on missing/empty secrets | ✅ |
| OpenTelemetry OTLP/gRPC tracing | ✅ |
| Stable JSON error codes (`schema_validation_failed`, `egress_denied`, `request_too_large`, `invalid_request`, `upstream`) | ✅ |
| `lightrail config validate` CLI | ✅ |
| Manual Kubernetes sidecar injection (init container + redirect rules) | ✅ |

**Not yet implemented:** HTTP/2, gRPC, SQL, WebSocket, encrypted-secrets seal CLI helper. TLS connections that match a schema rule but are not in `mitm_hosts` are rejected because their bodies cannot be validated without interception.

## Quick start

### 1. Validate a configuration

```bash
# Deny-all starting point (safe default)
go run ./cmd/lightrail/cli config validate --config examples/deny-all.yaml

# Sample config with an MCP/JSON-RPC rule
go run ./cmd/lightrail/cli config validate --config examples/config.yaml

# Provider examples
go run ./cmd/lightrail/cli config validate --config examples/providers/aws.yaml
go run ./cmd/lightrail/cli config validate --config examples/providers/hashicorp-vault.yaml
```

### 2. Run the sidecar (Linux)

```bash
go run ./cmd/lightrail/sidecar --config examples/config.yaml
```

The default config path is `/etc/lightrail/config.yaml`. Run inside the target
network namespace so redirected egress reaches the listener.

### 3. Build binaries

```bash
go build -trimpath -o bin/lightrail-sidecar ./cmd/lightrail/sidecar
go build -trimpath -o bin/lightrail ./cmd/lightrail/cli
```

Cross-build for Linux from any host:

```bash
GOOS=linux GOARCH=amd64 go build -trimpath -o bin/lightrail-sidecar ./cmd/lightrail/sidecar
GOOS=linux GOARCH=arm64 go build -trimpath -o bin/lightrail-sidecar ./cmd/lightrail/sidecar
```

### Seal encrypted secrets

Create an encrypted secrets file for the `file://` provider:

```bash
echo '{"api-token":"super-secret-value","db-password":"db-secret"}' \
  | go run ./cmd/lightrail/cli seal --key-env LIGHTRAIL_FILE_KEY \
    > examples/providers/secrets.enc.json
```

The key is read from `--key-env` or `--key-file`. Base64-encoded keys are
decoded; other key material is SHA-256-derived to 32 bytes. Output is
`{"name":"base64(nonce||AES-256-GCM ciphertext)"}` with the secret name as
GCM associated data — matching the file provider's expected format.

### Deploy with Docker Compose

See `examples/docker-compose/` for a complete Docker Compose stack with
Lightrail and a sample app:

```bash
docker compose -f examples/docker-compose/docker-compose.yml up --build
```

### Deploy on Kubernetes

See `examples/kubernetes/` for a Kubernetes Deployment with init container,
ConfigMap, and optional RBAC for `k8s://` secret references:

```bash
kubectl apply -f examples/kubernetes/serviceaccount.yaml
kubectl apply -f examples/kubernetes/configmap.yaml
kubectl apply -f examples/kubernetes/deployment.yaml
```

## Configuration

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
```

### Top-level fields

| Field | Type | Required | Description |
|---|---|---|---|
| `port` | int | yes | Listener port |
| `log_level` | string | no | `debug`, `info`, `warn`, `error` |
| `throughput` | object | yes | Concurrency limits (`max_concurrent_connections`) |
| `rules` | list | no | Routing/validation rules (empty = deny all) |
| `secrets_provider` | list | no | Secret backend entries |
| `tracing` | object | no | OpenTelemetry OTLP config |

### Rule shape

```yaml
rules:
  - endpoint:
      type: exact
      value: api.example.com
    rule:
      upstream_timeout: 30s
      max_request_bytes: 1048576
      max_response_bytes: 8388608
      schema: <JSON Schema document>
```

- `type`: `exact`, `wildcard`, or `regexp`. Omitted `type` defaults to `exact`.
- Matching is first-match-wins against the HTTP Host / TLS SNI.
- `schema` validates the full JSON body (JSON-RPC/MCP envelope included).
- A missing or empty `schema` means no body validation for that endpoint.
- `mitm_hosts` lists hostnames for which TLS should be intercepted (MITM).
  Requires `mitm_ca_cert` and `mitm_ca_key` paths to a CA certificate/key pair.
  Lightrail generates a leaf certificate for each SNI host, signed by the CA,
  terminates TLS from the client, inspects the HTTP request, then re-encrypts
  to the upstream. Clients must trust the configured CA.

### Error codes

Lightrail returns stable JSON errors with the appropriate HTTP status:

| Code | Status | Meaning |
|---|---|---|
| `invalid_request` | 400 | Malformed HTTP request |
| `request_too_large` | 413 | Body exceeds `max_request_bytes` |
| `schema_validation_failed` | 403 | Body failed JSON Schema validation |
| `egress_denied` | 403 | No rule matched the destination |
| `upstream` | 502 | Upstream connection/response failure, including response body exceeding `max_response_bytes` |

## Secret providers

Secrets are **references**, never values. A binding maps a reference to one
injection target on a specific endpoint:

```yaml
secrets_provider:
  - provider:
      vault:
        address: "https://vault.example.com"
        auth:
          method: kubernetes
          role: lightrail
    bindings:
      - name: api-token
        endpoint: { type: exact, value: api.example.com }
        ref: "vault://secret/data/lightrail/api-token#value"
        inject:
          header: Authorization
          prefix: "Bearer "
```

### Reference schemes

| Scheme | Backend | Example ref |
|---|---|---|
| `vault://` | HashiCorp Vault | `vault://secret/data/lightrail/api-token#value` |
| `aws-sm://` | AWS Secrets Manager | `aws-sm://production/api-token` |
| `gcp-sm://` | GCP Secret Manager | `gcp-sm://projects/corp-prod/secrets/api-token/versions/latest` |
| `azure-kv://` | Azure Key Vault | `azure-kv://corp.vault.azure.net/secrets/api-token` |
| `k8s://` | Kubernetes Secrets | `k8s://api-token#token` |
| `file://` | Encrypted local file | `file://api-token` |
| `env://` | Environment variable | `env://API_TOKEN` |

`env://` needs no configured provider. All other schemes require a matching
backend entry, initialized lazily only when a binding actually references it.

### Injection targets

`inject` selects exactly one target:

- `header: Authorization` — sets an HTTP header (with optional `prefix: "Bearer "`).
- `query: token` — adds a query parameter.
- `body: params.api_key` — sets a dotted JSON path to the secret as a JSON string (injected before schema validation).

`inject.env` and `inject.metadata` are rejected at config validation for outbound HTTP.

### Providers

See `examples/providers/` for ready-to-validate examples:

- `aws.yaml` — AWS Secrets Manager
- `gcp.yaml` — GCP Secret Manager
- `azure.yaml` — Azure Key Vault
- `hashicorp-vault.yaml` — Vault (token, Kubernetes SA, JWT, AppRole auth)
- `kubernetes.yaml` — Kubernetes Secrets

**Vault token renewal:** For Kubernetes, JWT, and AppRole auth methods, the
Vault token is renewed in the background at half the lease duration so it does
not expire mid-session. Static tokens (token auth) are used as-is and are not
renewed.

**AppRole:** The AppRole login payload sends only `role_id` and `secret_id`
— no stray `role` field, which some Vault versions reject.

**AWS Secrets Manager** supports an optional `endpoint` field (e.g. for
LocalStack or VPC endpoints). When set, all Secrets Manager API calls go to
that endpoint instead of the AWS default.

**GCP Secret Manager** requires a `project`. Binding refs must target the
configured project (`projects/<project>/secrets/<name>/versions/<version>`);
refs targeting a different project are rejected.

The Kubernetes provider is scoped to the `namespace` configured in
`secrets_provider[].provider.kubernetes.namespace`. A binding's ref is
`k8s://secret-name#key` — the namespace comes from the provider config, not
the ref. If a ref includes a namespace prefix (`ns/secret-name#key`), it must
match the configured namespace or the request is rejected.
- `encrypted-file.yaml` — AES-256-GCM encrypted local file

Vault auth methods: `token` (`token_env`, `token_file`, `VAULT_TOKEN`),
`kubernetes` (service-account JWT + role), `jwt` (`jwt_env`), `approle`
(`VAULT_ROLE_ID` / `VAULT_SECRET_ID`).

Encrypted file format — `{"name": "base64(nonce || AES-256-GCM ciphertext)"}`.
The key comes from `key_env` or `key_file`; base64 keys are decoded, other key
material is SHA-256-derived to 32 bytes. The secret name is used as GCM
associated data.

## Tracing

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

## Architecture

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

**Key design decisions:**

- **Transparent capture**, no sidecar protocol. Traffic is redirected by netfilter
  inside the pod or local network namespace; Lightrail demuxes by port, SNI/ALPN,
  and magic bytes.
- **MITM allowlist.** TLS is passed through by default and intercepted only for
  configured upstreams, so most egress stays end-to-end encrypted.
- **Manual Kubernetes injection.** An init container installs redirect rules; a
  non-root sidecar does the proxying. No control plane, no CRDs.
- **Structured YAML rules**, not a scripting language. Each endpoint rule selects
  JSON Schema request validation.
- **Egress only** in v1.

## Kubernetes sidecar injection (manual)

Lightrail is injected manually — there is no webhook or operator. A typical pod
spec:

```yaml
initContainers:
  - name: lightrail-redirect
    image: ...
    command: ["/install-redirect.sh"]   # installs netfilter rules in the pod netns
containers:
  - name: app
    image: my-app
  - name: lightrail
    image: alserok/lightrail:latest
    args: ["--config", "/etc/lightrail/config.yaml"]
    volumeMounts:
      - name: config
        mountPath: /etc/lightrail
    securityContext:
      runAsNonRoot: true
      capabilities:
        add: ["NET_ADMIN"]   # only needed if the sidecar installs its own redirect
volumes:
  - name: config
    configMap:
      name: lightrail-config
```

Run the sidecar inside the target network namespace (`hostNetwork` or shared pod
netns) so redirected egress reaches its listener.

## Security

- Secret values never appear in configuration; only references do.
- Injection is fail-closed: a missing or empty secret blocks the request.
- Secrets are redacted from structured logs.
- Config is strictly validated at startup (`lightrail config validate`).
- One binary, no control plane — configuration travels through GitOps/CI.

See [SECURITY.md](SECURITY.md) for the full security model and threat notes.

## Development

```bash
go test ./...
go vet ./...
gofmt -l cmd internal
```

On Linux (CI):

```bash
go test -race ./...
```

CI also runs `govulncheck` against the dependency set.

## License

Apache 2.0 — see [LICENSE](./LICENSE).
