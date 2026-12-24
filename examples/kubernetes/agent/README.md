# Agent with a mock LLM behind a transparent Lightrail sidecar, on Kubernetes

The same demo as [`examples/docker/`](../../docker/): an AI agent reasons with
a deterministic mock LLM speaking Ollama's `/api/chat` protocol, calls MCP
tools, and fetches URLs — with **zero knowledge** that its egress is policed.
Here the pod does what the compose netns did there: the agent and Lightrail
share the pod's network namespace, an init container installs the netfilter
redirect rules, and the policy decides what may leave:

| Destination | Rule |
|---|---|
| `ollama` | Allowed (the agent's mock LLM backend; same timeout budget as a real model) |
| `mcp` | Allowed; JSON-RPC 2.0 envelope validated; PII masked both ways; `Authorization: Bearer …` injected from Vault |
| `example.com` | Allowed; responses cached in Redis for 60s |
| anything else | **Denied** (`403 egress_denied`) |

## Apply

```bash
kubectl apply -f examples/kubernetes/agent/
```

Order does not matter, and no namespace is assumed — everything lands in
whatever namespace `kubectl` targets. The agent pod's init containers gate
startup:

1. `wait-for-vault`, `wait-for-mcp` — poll the services directly (before any
   redirect rules exist).
2. `redirect` — runs the same Lightrail image with `--install-redirect` and
   installs the nftables rules **last**, because the sidecar container only
   starts after every init container completes: rules first would send the
   waiting traffic into a listener that does not exist yet.

There is no model pull Job or PVC: the `ollama` service is a small scripted
stand-in speaking Ollama's wire protocol, so startup is just Vault, Redis,
MCP and the mock.

The `lightrail` and `agent` containers then start together in the shared
namespace. No `/etc/hosts` hack is needed here (unlike the compose variant):
the pod's cluster DNS serves the shared namespace.

## Watch

```bash
kubectl logs deployment/agent -c agent -f    # policy self-check + tool loop
kubectl logs deployment/agent -c lightrail   # every egress decision
kubectl logs deployment/mcp                  # Vault-injected header + masked request bodies
kubectl logs deployment/ollama               # scripted mock LLM turns
```

The agent starts with a deterministic self-check — a valid MCP call and an
invalid one:

```
agent: valid call reached the tool, echoed back: {"text": "email ****.com, card ****4242"}
agent: masking ok: PII never reached the tool unmasked
agent: invalid call blocked: {"error":{"code":"schema_validation_failed",...
```

The MCP server logs the body Lightrail actually forwarded, proving request
masking on the wire — the echo call arrives already redacted:

```
mcp: request body: {"id":50,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"text":"email ****.com, card ****4242"},"name":"echo"}}
```

Then the model-driven loop runs: a repeated `http://example.com/` fetch
served from the Redis cache (inspect with
`kubectl exec deployment/redis -- redis-cli --scan` / `info commandstats`) and
the deliberately blocked `http://www.example.com/` fetch.

## Files

| File | Contains |
|---|---|
| `agent.yaml` | ConfigMaps (policy + agent script) and the agent pod: inits + sidecar + agent |
| `ollama.yaml` | Mock LLM ConfigMap (script), Deployment, Service |
| `vault.yaml` | Vault dev-mode Deployment, Service, seed Job |
| `redis.yaml` | Redis Deployment + Service |
| `mcp.yaml` | MCP tool server ConfigMap, Deployment, Service |

The embedded `agent.py`, `config.yaml`, `mcp/server.py`, and
`ollama/server.py` mirror `examples/docker/` — keep them in sync when the demo
changes.

## Notes

- **Vault runs in dev mode** (in-memory, unsealed, root token `root`). It is
  demo-only. A vault pod restart loses the seed — re-run the seeding Job.
  Production uses kubernetes/jwt/approle auth; see
  [docs/secret-providers.md](../../../docs/secret-providers.md).
- **The seed Job is immutable.** Before re-applying after a change, delete it:
  `kubectl delete job vault-seed --ignore-not-found`.
- **The sidecar image** defaults to `ghcr.io/alserok/lightrail:latest`. To run
  a local build instead: `docker build -f extra/Dockerfile -t lightrail:dev .`
  then load it into your cluster (`kind load docker-image lightrail:dev`,
  `minikube image load lightrail:dev`) and update the image in `agent.yaml`.
- The `redirect` init container runs Lightrail with `--install-redirect` as
  root with `NET_ADMIN`; everything else runs unprivileged (Lightrail is
  distroless nonroot, uid 65532 — which is also what keeps its own upstream
  dials out of the redirect). The binary installs a single `inet lightrail`
  nftables table over netlink (no shell or `iptables` package), covering IPv4
  and IPv6: TCP goes to Lightrail, non-DNS UDP is rejected so QUIC/HTTP3 falls
  back to TCP, and loopback is exempt because Docker-style DNS rewrites use it.
  For a real-SDK LangChain/LangGraph variant (Docker-only), see
  [`examples/langchain/`](../../langchain/).

## Tear down

```bash
kubectl delete -f examples/kubernetes/agent/
```
