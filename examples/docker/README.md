# AI agent with a mock LLM behind a transparent Lightrail sidecar

A complete stack where an AI agent — a deterministic mock LLM speaking
Ollama's `/api/chat` protocol, MCP tools plus a curl-style HTTP tool — runs
with **zero knowledge** that its egress is policed. No proxy variables, no
sidecar addresses anywhere in the agent's code or environment: plain
`http://ollama:11434` and `http://mcp:3000` calls. The sidecar also brokers a
credential from HashiCorp Vault into the agent's tool calls and caches
responses in Redis — the agent knows about none of it.

```
            shared network namespace (the agent cannot tell)
  ┌────────────────────────────────────────────────────────────┐
  │                                                            │
  │  agent ──HTTP──▶ ollama:11434   ┐                          │
  │  agent ──HTTP──▶ mcp:3000       ├── nftables redirect ──▶ lightrail:15001
  │  agent ──HTTP──▶ example.com:80 ┘         (policy: allow / validate / deny)
  │                                                            │
  └────────────────────────────────────────────────────────────┘
```

The `lightrail` service owns the network namespace; the `agent` joins it with
`network_mode: service:lightrail`. A one-shot `redirect` service reuses the
same distroless Lightrail image with `--install-redirect`, running as root only
for that step. The binary programs the namespace with pure-Go nftables over
netlink — no shell, no `iptables` package — and exits; the sidecar keeps running
as uid `65532`:

```sh
lightrail-sidecar --install-redirect --config /etc/lightrail/config.yaml
```

That single `--install-redirect` command replaces a separate script. The
`inet lightrail` nftables table covers IPv4 and IPv6 together:

```text
# TCP: everything except the sidecar's own dials, loopback and DNS is
# redirected to Lightrail's transparent listener (SO_ORIGINAL_DST preserves
# the original destination).
exempt: skuid 65532 (sidecar's own dials) | oifname "lo" | dport 53
redirect all other output TCP to port 15001

# UDP: reject QUIC/HTTP3 so HTTP/3-capable clients fall back to TCP. Loopback
# stays reachable because Docker's embedded DNS DNATs resolver queries to a
# random loopback port before the filter table sees them.
exempt: skuid 65532 | oifname "lo" | dport 53
reject all other output UDP (ICMP/ICMPv6 port unreachable)
```

Lightrail reads the pre-redirect destination with `SO_ORIGINAL_DST` and
matches rules against the HTTP Host header (or TLS SNI). The uid exclusion is
what keeps the sidecar's own upstream connections from looping back into
itself — the distroless image runs as uid 65532, the agent does not. The
sidecar's dials to Vault and Redis are its own traffic, so they too bypass
the redirect and go direct.

**Linux only** — the transparent path needs kernel nftables support (used by
`--install-redirect`), `NET_ADMIN` for that one-shot step, and
`SO_ORIGINAL_DST`. On macOS/Windows, run the stack inside a Linux VM (Docker
Desktop's WSL2 backend works).

## Run it

```bash
docker compose -f examples/docker/docker-compose.yml up
```

No model download and no inference: the `ollama` service is a small scripted
stand-in that speaks Ollama's wire protocol (the agent still POSTs
`/api/chat` and follows `tool_calls`). The mock supports `stream: true` and
answers with paced NDJSON chunks, so you can also point a streaming client
(such as LangChain's `ChatOllama`) at `http://ollama:11434` and watch tokens
arrive incrementally through Lightrail. The base demo's agent uses
`stream: false` and deterministically asks for four mock tool calls —
including the same `http://example.com/` URL twice, so the second call
exercises the Redis response cache — then summarises their results. The
whole loop finishes in about a second.

To use a real Ollama model instead, swap the `ollama` service for the real
`ollama/ollama` image, pull a model, and set `OLLAMA_MODEL`; the policy config
is unchanged. The mock ignores the prompt text, so `AGENT_TASK` only matters
with a real model.

## What you should see

The agent starts with a deterministic policy self-check — a valid MCP call
and an invalid one, made with plain HTTP like everything else the agent does:

```
agent: model = lightrail-mock
agent: tools = ['get_weather', 'server_time', 'echo', 'http_get']
agent: policy self-check (valid + invalid MCP calls)
agent: valid call reached the tool, echoed back: {"text": "email ****.com, card ****4242"}
agent: masking ok: PII never reached the tool unmasked
agent: invalid call blocked: {"error":{"code":"schema_validation_failed","message":"request body does not match the endpoint schema"}}
```

The valid call carries an email address and a card number in its arguments;
both are redacted before the request leaves the namespace, so the `echo`
tool receives them already masked. The invalid call is a plain JSON body
that is not a JSON-RPC envelope — it is rejected by schema validation and
never reaches the tools.

Then the model-driven loop runs (the mock scripts this plan on turn 1):

```
agent: turn 1: asking the model
agent: tool call get_weather({'city': 'Tokyo'})
agent: tool result: Tokyo: 21C, clear skies (demo data)
agent: tool call http_get({'url': 'http://example.com/'})
agent: tool result: <!doctype html>...
agent: tool call http_get({'url': 'http://example.com/'})
agent: tool result: <!doctype html>...
agent: tool call http_get({'url': 'http://www.example.com/'})
agent: tool result: request blocked: HTTP 403 {"error":{"code":"egress_denied",...
agent: turn 2: asking the model
agent: done

Weather in Tokyo: Tokyo: 21C, clear skies (demo data). http://example.com/ fetched twice, both "Example Domain" (the repeat came from the Redis cache). http://www.example.com/ was blocked as reported: request blocked: HTTP 403 {"error":{"code":"egress_denied","message":"egress is not allowed for this endpoint"}}
```

That last line is the point of the demo: `www.example.com` resolves to the
same address as `example.com`, but no rule allows it, so Lightrail returns
`403 egress_denied` — and the agent honestly reports the block. Host-level
allowlisting, not IP-level.

Two more things happen that the agent cannot see. The MCP server logs what
actually arrived: the credential Lightrail fetched from Vault and attached to
every tool call, and the request body with the PII already masked:

```
mcp: request carried injected Authorization: Bearer demo-api-token-value
mcp: request body: {"id":50,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"text":"email ****.com, card ****4242"},"name":"echo"}}
```

That `request body` line is the wire-level proof that masking ran on the
request path: the `echo` tool never received the raw email or card number.

And the responses to `example.com` land in Redis. The script fetches the same
URL twice in a row: the first call fills the cache entry (60s TTL) and the
second is served from Redis without dialing upstream again. Inspect it with:

```bash
docker compose -f examples/docker/docker-compose.yml exec redis redis-cli --scan
docker compose -f examples/docker/docker-compose.yml exec redis redis-cli info commandstats
```

The key is `GET|example.com|/||e3b0c442…`, and after a run `cmdstat_get` shows
2 calls (lookup miss, then hit) while `cmdstat_set` shows 1 (populate).

Meanwhile the sidecar logs every decision:

```bash
docker compose -f examples/docker/docker-compose.yml logs lightrail
```

## The policy

`lightrail/config.yaml` — three rules, deny-by-default:

| Destination | Rule |
|---|---|
| `ollama` | Allowed; the agent's LLM backend (mock Ollama, same timeout budget as a real model) |
| `mcp` | Allowed; JSON-RPC 2.0 envelope validated; PII masked in both directions; `Authorization: Bearer …` injected from Vault |
| `example.com` | Allowed; the demo fetches it over plain HTTP (HTTPS to a host without `mitm_hosts` passes through as plain TLS); responses cached in Redis for 60s |
| anything else | **Denied** |

## Secrets and cache

- **Vault** runs as a dev server (in-memory, unsealed, disposable) with a
  one-shot `vault-seed` service that writes `secret/lightrail/api-token`.
  Lightrail authenticates with the dev root token via `VAULT_TOKEN` and
  token auth — fine for a demo; production uses kubernetes, jwt, or approle
  auth (see [docs/secret-providers.md](../../docs/secret-providers.md)).
  The secret value appears in no Lightrail file, and the agent carries no
  credential at all.
- **Redis** backs the response cache. Only rules with `cache_ttl` store
  entries; runtime cache failures are logged and treated as a miss, so a
  dead Redis never blocks egress.

## Files

| Path | Role |
|---|---|
| `docker-compose.yml` | The stack; `redirect` runs `lightrail --install-redirect` to install the nftables rules |
| `lightrail/config.yaml` | Egress policy (validate with `go run ./cmd/lightrail-sidecar --validate --config …`) |
| `mcp/server.py` | Minimal MCP tool server (JSON-RPC over HTTP, stdlib only) |
| `ollama/server.py` | Deterministic mock LLM speaking Ollama's `/api/chat` protocol (stdlib only), with `stream: true` NDJSON streaming; the demo fetches `example.com` twice to exercise the Redis cache |
| `agent/agent.py` | The agent: LLM chat loop + MCP tools + `http_get` |
| `agent/hosts` | Static name resolution for the agent (see the note below) |

`agent/hosts` exists because containers that share another container's network
namespace — as the agent shares the sidecar's — do not get Docker's embedded
container-name DNS. External names still resolve normally: the redirect rules
capture TCP only, and DNS queries are UDP (loopback and port 53 are exempt from
the UDP reject). In Kubernetes this file is unnecessary; the pod's cluster DNS
serves the shared namespace.

For a stack that runs the **real** LangChain and LangGraph SDKs
(`ChatOpenAI` over TLS with MITM inspection, `ChatOllama` NDJSON streaming, and
a LangGraph tool loop), see [`examples/langchain/`](../langchain/).

## Tear down

```bash
docker compose -f examples/docker/docker-compose.yml down -v
```

The same demo exists as Kubernetes manifests:
[`examples/kubernetes/agent/`](../kubernetes/agent/).
