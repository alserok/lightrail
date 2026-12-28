# Real LangChain + LangGraph + MCP agent on Kubernetes behind a transparent Lightrail sidecar

This is the Kubernetes counterpart of
[`examples/agent-docker/`](../agent-docker/): the same real Python
SDKs, the same policy controls, and the same Vault + Redis dependencies, with
the stack deployed as Kubernetes Deployments, Services, and a one-shot Job.

- `langchain-openai`'s `ChatOpenAI` — the official `openai` SDK over `httpx` —
  talking HTTPS to an OpenAI-compatible endpoint, streamed with server-sent
  events.
- `langchain-ollama`'s `ChatOllama` — Ollama's NDJSON streaming protocol.
- An explicit **LangGraph** `StateGraph` (`MessagesState`, a model node, a
  `ToolNode`, `tools_condition`, and an `InMemorySaver` checkpointer) driving
  the tool loop with `astream_events`.
- `langchain-mcp-adapters` (`MultiServerMCPClient`, `load_mcp_tools`) with the
  official `mcp` SDK's **Streamable HTTP** transport, loading real MCP tools
  from a real MCP server built with the official `mcp` Python SDK.
- HashiCorp Vault (dev mode) for the brokered `Authorization` token and Redis
  for the response cache.

The Python service code, requirements, and Dockerfiles are shared with
[`examples/agent-docker/`](../agent-docker/); this directory contains
the Kubernetes deployment, its policy, and its demo certificates.

```
                         shared pod network namespace (the agent cannot tell)
  ┌────────────────────────────────────────────────────────────────────────────┐
  │  Pod "agent"                                                               │
  │    init: wait-for-secret / ollama / mcp / openai-mock → redirect (root)     │
  │                                                                            │
  │    LangChain/LangGraph + MCP agent                                          │
  │      ChatOpenAI ──HTTPS openai-mock──▶ TLS MITM, schema, Vault token ──────┼──▶ Service openai-mock
  │      ChatOllama ──HTTP ollama:11434──▶ NDJSON passthrough ─────────────────┼──▶ Service ollama
  │      MCP tools  ──HTTP mcp:3000/mcp──▶ schema + mask + Vault token ────────┼──▶ Service mcp (MCP SDK)
  │      http_get   ──HTTP example.com───▶ Redis-cached fetch ─────────────────┼──▶ internet
  │                 ──HTTP www.example.com──▶ denied (403 egress_denied)        │
  │                                                                            │
  │    Lightrail sidecar (nonroot, uid 65532, port 15001)                      │
  └────────────────────────────────────────────────────────────────────────────┘
```

All containers in the `agent` pod share one network namespace, exactly like
the Compose stack. The agent has no proxy variables and no sidecar address; its
only awareness of Lightrail is `SSL_CERT_FILE` pointing at the demo CA, because
`openai-mock` is deliberately TLS-intercepted (`mitm_hosts`).

## One difference from Docker Compose: the OpenAI hostname

Docker Compose uses an `/etc/hosts` file to map `api.openai.com` to the mock
container. Kubernetes pods get their `/etc/hosts` from kubelet, and a portable
manifest cannot put a dynamically allocated Service IP into `hostAliases` or a
`/etc/hosts` volume. So this example uses the mock Service's cluster DNS name
directly:

```
OPENAI_BASE_URL=https://openai-mock/v1
```

The policy rule and `mitm_hosts` entry use `openai-mock` instead of
`api.openai.com`. TLS interception, CA trust, Vault credential injection,
JSON Schema validation, and SSE streaming are otherwise identical. The mock
certificate is signed by the demo CA for both `openai-mock` and
`api.openai.com`; the upstream leg verifies it and presents the demo client
certificate (mTLS), just like the Compose stack.

## Prerequisites

- Kubernetes v1.25+.
- Linux nodes with nftables. The `redirect` init container needs `NET_ADMIN`
  (and root for that one-shot step) to install the redirect rules; the
  Lightrail sidecar itself runs unprivileged.
- A default StorageClass is not needed; the stack uses no PVCs. Vault dev mode
  is in-memory by design.
- Cluster egress to `example.com` for the Redis-cache/deny-by-default tool
  calls. `www.example.com` must resolve but is denied by policy before egress.
- Ability to build images and make them visible to the cluster (examples below
  use minikube and kind).

## Build images

All commands are run from the repository root. The Python images reuse the
Dockerfiles and source from `examples/agent-docker/`; the two mock
Dockerfiles live under `images/`.

```bash
# Lightrail sidecar / redirect image
docker build -f extra/Dockerfile -t ghcr.io/alserok/lightrail:latest .

# OpenAI-compatible mock (TLS + SSE) and Ollama mock (NDJSON)
docker build -f examples/agent-k8s/images/openai-mock.Dockerfile \
  -t lightrail-langchain-openai-mock:latest examples/agent-docker
docker build -f examples/agent-k8s/images/ollama.Dockerfile \
  -t lightrail-langchain-ollama:latest examples/agent-docker

# Real MCP server and real LangChain/LangGraph agent
docker build -f examples/agent-docker/mcp/Dockerfile \
  -t lightrail-langchain-mcp:latest examples/agent-docker/mcp
docker build -f examples/agent-docker/agent/Dockerfile \
  -t lightrail-langchain-agent:latest examples/agent-docker/agent
```

Load the images into your cluster. For minikube:

```bash
for image in \
  ghcr.io/alserok/lightrail:latest \
  lightrail-langchain-openai-mock:latest \
  lightrail-langchain-ollama:latest \
  lightrail-langchain-mcp:latest \
  lightrail-langchain-agent:latest; do
  minikube image load "$image"
done
```

For kind, replace `minikube image load` with `kind load docker-image`. If you
build directly inside minikube's Docker daemon (`eval $(minikube docker-env)`),
no separate load step is needed. The manifests use `imagePullPolicy:
IfNotPresent`, so preloaded images are used. If you use a registry, update the
image names in the manifests or with `kustomize edit set image`.

## Deploy

Everything lands in whatever namespace `kubectl` targets. This example does
not create a Namespace, so short Service DNS names (`vault`, `redis`, `ollama`,
`mcp`, `openai-mock`) keep working. On a fresh cluster you can create and use
one explicitly:

```bash
kubectl create namespace langchain-demo
kubectl apply -k examples/agent-k8s -n langchain-demo
```

## Watch

```bash
# Agent output: first watch init containers complete, then follow the demo
kubectl logs deployment/agent -c agent -f

# Wire-level proof: injected Authorization and masked MCP request bodies
kubectl logs deployment/mcp -f
kubectl logs deployment/openai-mock -f
kubectl logs deployment/ollama -f

# Every egress decision
kubectl logs deployment/agent -c lightrail -f
```

On success the agent container remains running (it sleeps after the demo) so
the Deployment stays healthy for log inspection. To run the demo again:

```bash
kubectl rollout restart deployment/agent
kubectl logs deployment/agent -c agent -f
```

The representative agent output matches the Docker example, except for the
`openai-mock` base URL and the trailing sleep notice:

```
langchain: MCP Streamable HTTP initialize ok: lightrail-demo-mcp 1.30.0
langchain: MCP tools loaded via langchain-mcp-adapters: ['delete_all', 'echo', 'get_weather', 'server_time']
langchain: policy self-check (valid + invalid MCP calls)
langchain: valid call echoed back: email ****.com, card ****1111
langchain: masking ok: PII never reached the tool unmasked
langchain: invalid call blocked: {"error":{"code":"schema_validation_failed",...}}
langchain: MCP tool policy blocked delete_all: {"error":{"code":"tool_denied",...}}
langchain: response schema + response masking + cache ok: email='****.com' (second call served masked)
langchain: response_schema failure blocked: 502 response_schema_failed
langchain: per-tenant rate limit ok: tenant-a=[200, 200, 429], tenant-b=200
langchain: compressed request decode + gzip response decode ok: received='compressed hello', request_encoding='identity'
langchain: incremental stream masking ok: first line after 18 ms, rest over 752 ms
langchain: destination/SSRF policy blocked 169.254.169.254 metadata
langchain: DNS policy blocked blocked.example
langchain: ChatOllama NDJSON streaming test (http://ollama:11434)
langchain: LangGraph StateGraph agent -> https://openai-mock/v1
langchain: compiled LangGraph graph nodes = ['__end__', '__start__', 'model', 'tools']
langchain: tools offered to model = ['delete_all', 'echo', 'get_weather', 'http_get', 'server_time']
langchain: LangGraph model call 1: requested 5 tool call(s): ['get_weather', 'echo', 'http_get', 'http_get', 'http_get']
langchain: tool -> get_weather({'city': 'Tokyo'})
langchain: tool -> echo({'text': 'email jane.doe@example.com, card 4111 1111 1111 1111'})
langchain: tool -> http_get({'url': 'http://example.com/'})
langchain: tool -> http_get({'url': 'http://example.com/'})
langchain: tool -> http_get({'url': 'http://www.example.com/'})
langchain: tool <- echo: email ****.com, card ****1111
langchain: tool <- http_get: request blocked: HTTP 403 {"error":{"code":"egress_denied",...}}
langchain: LangGraph final answer:
...
langchain: LangGraph checkpoint persisted 8 messages for thread lightrail-demo
langchain: demo complete
langchain: demo finished; sleeping so the pod stays Ready for log inspection
```

The MCP server log proves request masking and Vault injection on the wire:

```
mcp: request carried injected Authorization: Bearer demo-api-token-value
mcp: request body: {"id":...,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"text":"email ****.com, card ****1111"},"name":"echo"}}
```

The OpenAI mock log proves the Vault token replaced the agent's placeholder key:

```
openai-mock: POST /v1/chat/completions model=lightrail-openai-mock stream=True messages=1 tools=4 Authorization='Bearer demo-api-token-value'
```

## The policy

`lightrail/config.yaml`:

| Destination | Rule |
|---|---|
| `ollama` `/demo/*` | Method+path matched self-check rules: response schema, response masking, Redis cache, response-schema failure, per-tenant rate limit, gzip request/response decoding, incremental NDJSON stream masking |
| `ollama` | Allowed; destination bound to its resolved cluster address (`allow_private_networks: true`); NDJSON streaming passthrough |
| `mcp` | `POST /mcp` only; MCP Streamable HTTP JSON-RPC envelope validated; PII masked both ways; `mcp_policy` method/tool allow and deny lists (`delete_all` denied); `Authorization` injected from Vault; destination-bound |
| `openai-mock` | TLS intercepted (`mitm_hosts`); upstream certificate verified against the demo CA (`upstream_tls.ca_cert`) with a client certificate for mTLS; `Authorization` injected from Vault; chat-completions request body schema-validated; SSE streamed; destination-bound |
| `example.com` | Allowed; responses cached in Redis for 60 s; public destination only; passes DNS allowlist |
| `blocked.example` | Rule exists, but `dns.denied_domains` rejects it with `403 destination_denied` (hostAlias maps it to TEST-NET for capture) |
| `169.254.169.254` | Rule exists, but metadata/SSRF destination checks reject it with `403 destination_denied` |
| anything else | **Denied** (`403 egress_denied`) |

Every parsed rule defaults to fail-closed destination binding (original
destination must match an address the host resolves to and pass SSRF checks)
and verified upstream TLS; the demo rules opt into private cluster addresses
explicitly and trust the demo CA for the TLS mock. Global `audit` logging,
the Prometheus endpoint, DNS name policy, and secret binding
`match`/TTL/refresh/stale settings are shared with the Docker policy. The DNS
proxy is enabled only in Compose; Kubernetes uses cluster DNS directly, so its
self-check skips the direct proxy query. See
[docs/configuration.md](../../docs/configuration.md) for the full policy
schema.

The MCP rule relies on Streamable HTTP's stateless JSON-response mode: every
MCP exchange is one `POST /mcp` JSON-RPC body and one `application/json` reply,
so each message is a single schema-validatable, maskable body. The
`openai-mock` rule deliberately configures no response masking, keeping its SSE
stream incremental; response body masking on streams is also applied
incrementally (line-by-line) in current builds, and streams are never cached.

Like the Compose stack, the agent self-checks the new controls against the
Ollama mock's deterministic `/demo/*` routes before the LangGraph run:
response schema + response masking + masked Redis cache, fail-closed
`response_schema_failed` (502), per-tenant rate limiting (429), gzip
request/response decoding, incremental NDJSON stream masking, the metadata
SSRF destination block, the `blocked.example` DNS-name denial, and the MCP
`delete_all` tool denial. The `openai-mock` readiness check additionally
proves upstream TLS verification and mTLS. The Compose-only DNS proxy check is
skipped because that proxy is not enabled on Kubernetes.

## Vault and Redis

- **Vault** (`hashicorp/vault:1.17`, dev mode) stores
  `secret/lightrail/api-token` with `value=demo-api-token-value`. The
  `vault-seed` Job writes it. Lightrail resolves
  `vault://secret/data/lightrail/api-token#value` at request time for both the
  `mcp` and `openai-mock` bindings and overwrites the outbound `Authorization`
  header; neither the agent nor its environment contains the token.
- **Redis** (`redis:7-alpine`) is selected with `cache.backend: redis` and
  stores cached response bodies for `cache_ttl` rules. Inspect it with:

  ```bash
  kubectl exec deployment/redis -- redis-cli --scan
  kubectl exec deployment/redis -- redis-cli info commandstats
  ```

  The two agent fetches of `http://example.com/` produce one cache `set` and
  two `get`s.

## Init containers and startup order

The agent pod's init containers run sequentially and all talk to cluster
Services directly, before any redirect rules exist:

1. `wait-for-vault-secret` — waits until the `vault-seed` Job has written the
   secret.
2. `wait-for-ollama` — waits for the Ollama mock's `/api/tags`.
3. `wait-for-mcp` — waits for the MCP server's `/health`.
4. `wait-for-openai-mock` — waits for the HTTPS mock. The mock requires mTLS,
   so this init container verifies the
   demo CA and presents the demo client certificate; its readiness/liveness
   probes and the Docker healthcheck do the same.
5. `redirect` — runs the Lightrail image with `--install-redirect`, adding the
   pure-Go nftables rules over netlink in the pod's network namespace, then
   exits. It must run last because the Lightrail container only starts after
   all init containers finish.

Then the `lightrail` and `agent` containers start together in the shared
network namespace. The redirect excludes loopback, DNS (port 53), and the
Lightrail UID (65532), so Lightrail's own upstream dials and all DNS lookups
bypass the redirect.

## Files

| Path | Role |
|---|---|
| `kustomization.yaml` | Resource list and generated ConfigMaps (policy, CA, mock certificates, and mTLS client identity) |
| `agent.yaml` | Agent + Lightrail sidecar Deployment, init containers, and startup wiring |
| `openai-mock.yaml` | OpenAI-compatible TLS/SSE mock Deployment and Service |
| `ollama.yaml` | Ollama-compatible NDJSON mock Deployment and Service |
| `mcp.yaml` | Real MCP server Deployment and Service |
| `vault.yaml` | Vault dev Deployment, Service, and secret-seeding Job |
| `redis.yaml` | Redis Deployment and Service |
| `lightrail/config.yaml` | Kubernetes egress policy (validate with `go run ./cmd/lightrail-sidecar --validate --config examples/agent-k8s/lightrail/config.yaml`) |
| `certs/` | Demo CA, a CA-signed mock certificate valid for `openai-mock` and `api.openai.com`, and the CA-signed Lightrail mTLS client certificate (demo-only) |
| `images/openai-mock.Dockerfile`, `images/ollama.Dockerfile` | Images for the two mock servers, built from the shared Python sources |
| `../agent-docker/agent/`, `../agent-docker/mcp/` | Shared agent and MCP server source, requirements, and Dockerfiles |

The Docker and Kubernetes examples intentionally share the Python service code
and requirements; keep the shared files in sync when changing demo behavior.

## Notes and caveats

- **Vault dev mode is demo-only**: in-memory, unsealed, root token `root`. A
  Vault pod restart loses the seed. Delete and re-apply the seed Job (or the
  whole stack) after that. Production uses Kubernetes/JWT/AppRole auth; see
  [docs/secret-providers.md](../../docs/secret-providers.md).
- **The seed Job is immutable.** If you change its manifest, delete it before
  re-applying: `kubectl delete job vault-seed --ignore-not-found`.
- **The checked-in CA private key is demo-only.** In production, issue
  short-lived interception certificates from a protected CA or cert-manager.
  The agent pod only receives `ca.crt` via the `lightrail-ca` ConfigMap; the CA
  key is mounted only into the Lightrail container.
- **Fixed ConfigMap names** (no hash suffix): after editing the policy, apply
  the manifests (`kubectl apply -k examples/agent-k8s`). The sidecar watches
  its config file and hot-reloads valid policy changes without a restart;
  invalid policy reloads are rejected and the previous generation keeps
  serving. Certificate or image changes still require
  `kubectl rollout restart deployment/agent`.
- **Policy validation and guardrails:** validate config changes with
  `--validate` / `--simulate` before applying, and optionally apply
  [`deploy/k8s/validating-admission-policy.yaml`](../../deploy/k8s/validating-admission-policy.yaml)
  to enforce the sidecar/redirect security contexts at admission time. See
  [docs/kubernetes.md](../../docs/kubernetes.md).
- **No namespace is assumed.** `kubectl apply -k examples/agent-k8s` uses
  the current namespace. If you choose a namespace, pass `-n` to both `apply`
  and the `kubectl logs/exec` commands.
- **The Python images are local builds** in this example; in a real cluster
  publish them to a registry and pin immutable tags/digests.

## Tear down

```bash
kubectl delete -k examples/agent-k8s
# If you created a namespace:
# kubectl delete namespace langchain-demo
```
