# Ollama agent behind a transparent Lightrail sidecar

A complete stack where an AI agent — Ollama for reasoning, MCP tools plus a
curl-style HTTP tool — runs with **zero knowledge** that its egress is policed.
No proxy variables, no sidecar addresses anywhere in the agent's code or
environment: plain `http://ollama:11434` and `http://mcp:3000` calls.

```
            shared network namespace (the agent cannot tell)
  ┌────────────────────────────────────────────────────────────┐
  │                                                            │
  │  agent ──HTTP──▶ ollama:11434   ┐                          │
  │  agent ──HTTP──▶ mcp:3000       ├── iptables REDIRECT ──▶ lightrail:15001
  │  agent ──HTTP──▶ example.com:80 ┘         (policy: allow / validate / deny)
  │                                                            │
  └────────────────────────────────────────────────────────────┘
```

The `lightrail` service owns the network namespace; the `agent` joins it with
`network_mode: service:lightrail`. A one-shot `redirect` service installs
netfilter rules into that namespace:

```sh
iptables -t nat -A OUTPUT -m owner --uid-owner 65532 -j RETURN  # sidecar's own dials
iptables -t nat -A OUTPUT -o lo -j RETURN
iptables -t nat -A OUTPUT -p tcp --dport 53 -j RETURN           # DNS stays direct
iptables -t nat -A OUTPUT -p tcp -j REDIRECT --to-ports 15001   # everything else
```

Lightrail reads the pre-redirect destination with `SO_ORIGINAL_DST` and
matches rules against the HTTP Host header (or TLS SNI). The uid exclusion is
what keeps the sidecar's own upstream connections from looping back into
itself — the distroless image runs as uid 65532, the agent does not.

**Linux only** — the transparent path needs iptables and `SO_ORIGINAL_DST`.
On macOS/Windows, run the stack inside a Linux VM (Docker Desktop's WSL2
backend works).

## Run it

```bash
docker compose -f examples/ollama/docker-compose.yml up
```

First run downloads the model (~2 GB, cached in the `ollama-models` volume).
A smaller or different model:

```bash
OLLAMA_MODEL=qwen3:4b docker compose -f examples/ollama/docker-compose.yml up
```

A custom task:

```bash
AGENT_TASK="What time is it on the tool server? Then fetch https://example.com/." \
  docker compose -f examples/ollama/docker-compose.yml up
```

## What you should see

The agent discovers MCP tools, asks the model, and executes tool calls:

```
agent: tools = ['get_weather', 'server_time', 'http_get']
agent: turn 1: asking the model
agent: tool call get_weather({'city': 'Tokyo'})
agent: tool result: Tokyo: 21C, clear skies (demo data)
agent: tool call http_get({'url': 'http://example.com/'})
agent: tool result: <!doctype html>...
agent: tool call http_get({'url': 'http://www.example.com/'})
agent: tool result: request blocked: HTTP 403 {"error":{"code":"egress_denied",...
```

That last line is the point of the demo: `www.example.com` resolves to the
same address as `example.com`, but no rule allows it, so Lightrail returns
`403 egress_denied` — and the agent honestly reports the block. Host-level
allowlisting, not IP-level.

Meanwhile the sidecar logs every decision:

```bash
docker compose -f examples/ollama/docker-compose.yml logs lightrail
```

## The policy

`lightrail/config.yaml` — three rules, deny-by-default:

| Destination | Rule |
|---|---|
| `ollama` | Allowed; 300s timeout and 32 MiB response budget for long generations |
| `mcp` | Allowed; every request body validated against a JSON-RPC 2.0 envelope |
| `example.com` | Allowed; HTTPS passes through as plain TLS (no MITM configured) |
| anything else | **Denied** |

## Files

| Path | Role |
|---|---|
| `docker-compose.yml` | The stack; `redirect` installs the netfilter rules |
| `lightrail/config.yaml` | Egress policy (validate with `go run ./cmd/lightrail config validate --config …`) |
| `mcp/server.py` | Minimal MCP tool server (JSON-RPC over HTTP, stdlib only) |
| `agent/agent.py` | The agent: Ollama chat loop + MCP tools + `http_get` |
| `agent/hosts` | Static name resolution for the agent (see the note below) |

`agent/hosts` exists because containers that share another container's network
namespace — as the agent shares the sidecar's — do not get Docker's embedded
container-name DNS. External names still resolve normally: the redirect rules
capture TCP only, and DNS queries are UDP. In Kubernetes this file is
unnecessary; the pod's cluster DNS serves the shared namespace.

## Tear down

```bash
docker compose -f examples/ollama/docker-compose.yml down -v
```
