# Real LangChain + LangGraph agent behind a transparent Lightrail sidecar

[`examples/docker/`](../docker/) proves the transparent datapath with a
dependency-free agent. This stack keeps the same zero-config egress model but
runs the **real Python SDKs** an LLM agent ships with:

- `langchain-openai`'s `ChatOpenAI` — the official `openai` SDK over `httpx` —
  talking HTTPS to an OpenAI-compatible endpoint, streamed with server-sent
  events.
- `langchain-ollama`'s `ChatOllama` — Ollama's NDJSON streaming protocol.
- LangChain v1's `langchain.agents.create_agent` (a compiled LangGraph state
  graph) driving the tool loop with `astream_events`.

The model endpoints are deterministic local mocks speaking the same wire
protocols (fast, offline, reproducible), but every request goes through the
real clients, real TLS, real SSE/NDJSON framing and real streaming.

```
            shared network namespace (the agent cannot tell)
  ┌──────────────────────────────────────────────────────────────┐
  │  LangChain/LangGraph agent                                    │
  │    ChatOpenAI ──HTTPS api.openai.com──▶ TLS MITM, schema,     │
  │                                         Vault Authorization ──┼──▶ openai-mock (TLS)
  │    ChatOllama ──HTTP ollama:11434──────▶ NDJSON passthrough ──┼──▶ ollama mock
  │    tools      ──HTTP mcp:3000──────────▶ schema + mask + Vault┼──▶ mcp server
  │    tools      ──HTTP example.com───────▶ Redis-cached fetch ──┼──▶ internet
  │               ──HTTP www.example.com───▶ denied (403)         │
  └──────────────────────────────────────────────────────────────┘
```

The agent has no proxy variables and no sidecar address. Its only awareness
of the sidecar is `SSL_CERT_FILE` pointing at the demo CA, because
`api.openai.com` is deliberately TLS-intercepted (`mitm_hosts`) to validate
and credential the chat-completions request. That is the same trust setting
any HTTPS SDK needs when a host is MITM'd (see
[docs/configuration.md](../../docs/configuration.md#tls-interception-mitm_hosts)).

## Run it

```bash
docker compose -f examples/langchain/docker-compose.yml up --build
```

The one-shot `agent` service exits 0 when finished. Follow its log:

```bash
docker compose -f examples/langchain/docker-compose.yml logs -f agent
```

**Linux only** (kernel nftables for `--install-redirect`, plus
`SO_ORIGINAL_DST`); on Windows/macOS use Docker Desktop's WSL2 backend.

## What it proves

Run output from this repository's CI demo:

```
langchain: langchain 1.7.1 / langchain-openai 1.8.11 / langchain-ollama 1.2.0 / langgraph 1.3.6
langchain: openai 3.76.1 / ollama 0.6.5 / httpx 0.29.0
langchain: policy self-check (valid + invalid MCP calls)
langchain: valid call echoed back: {"text": "email ****.com, card ****1111"}
langchain: masking ok: PII never reached the tool unmasked
langchain: invalid call blocked: {"error":{"code":"schema_validation_failed",...}}
langchain: ChatOllama NDJSON streaming test (http://ollama:11434)
langchain: ChatOllama: first chunk after 46 ms, 6 chunks over 289 ms (0.24s of streaming after first chunk)
langchain: ChatOllama answer: Hello from the mock Ollama server. This answer is streamed as newline-delimited JSON.
langchain: LangChain agent -> https://api.openai.com/v1 (LangGraph runtime)
langchain: compiled agent graph nodes = ['__end__', '__start__', 'model', 'tools']
langchain: LangGraph model call 1: first chunk after 85 ms, 18 chunks over 452 ms (0.37s of streaming after first chunk)
langchain: LangGraph model call 1: requested 5 tool call(s): ['get_weather', 'echo', 'http_get', 'http_get', 'http_get']
langchain: tool -> get_weather({'city': 'Tokyo'})
langchain: tool -> echo({'text': 'email jane.doe@example.com, card 4111 1111 1111 1111'})
langchain: tool -> http_get({'url': 'http://example.com/'})
langchain: tool -> http_get({'url': 'http://example.com/'})
langchain: tool -> http_get({'url': 'http://www.example.com/'})
langchain: tool <- get_weather: Tokyo: 21C, clear skies (demo data)
langchain: tool <- http_get: request blocked: HTTP 403 {"error":{"code":"egress_denied",...}}
langchain: tool <- echo: {"text": "email ****.com, card ****1111"}
langchain: tool <- http_get: <!doctype html>...<title>Example Domain</title>...
langchain: LangGraph model call 2: first chunk after 66 ms, 28 chunks over 3646 ms (3.58s of streaming after first chunk)
langchain: LangGraph final answer:
Weather in Tokyo: Tokyo: 21C, clear skies (demo data). The echo tool came back masked: ...
langchain: demo complete
```

### 1. HTTPS TLS MITM with a real SDK

`ChatOpenAI` builds a regular `openai.AsyncOpenAI` client over `httpx`. Its
requests go to `https://api.openai.com/v1`, which `/etc/hosts` maps to the
`openai-mock` container. Lightrail's policy lists `api.openai.com` in
`mitm_hosts`, so it terminates the SDK's TLS with a leaf certificate minted
from the demo CA (trusted via `SSL_CERT_FILE`), negotiates HTTP/1.1, replaces
the placeholder `sk-lightrail-demo-placeholder` key with the Vault secret,
checks the chat-completions body against JSON Schema, and re-encrypts
upstream with SNI `api.openai.com`. The mock confirms what actually arrived:

```
openai-mock: POST /v1/chat/completions model=lightrail-openai-mock stream=True messages=1 tools=3 Authorization='Bearer demo-api-token-value'
```

### 2. Incremental streaming (SSE and NDJSON)

The mocks pace their output (OpenAI SSE ~150 ms per chunk, Ollama NDJSON
~80 ms per line). If Lightrail buffered the response, `astream` would see the
first chunk only after the whole delay. Instead the first chunk arrives in
tens of milliseconds and the remaining chunks keep arriving over the rest of
the response — the "streaming after first chunk" numbers above. SSE
(`text/event-stream`) and NDJSON (`application/x-ndjson`) both take the
incremental path; the mock OpenAI endpoint's second turn streams its final
answer over ~3.5 s while the first chunk is delivered after ~66 ms.

### 3. LangGraph tool loop and policy features

Tool calls issue real HTTP requests through the shared namespace:

- **MCP tools** — JSON-RPC envelope schema-validated, PII masked both ways
  (the `echo` tool receives `email ****.com, card ****1111`), and
  `Authorization: Bearer …` injected from Vault. The invalid MCP call is
  rejected before reaching the server. Check `docker compose … logs mcp` for
  the wire-level body and injected header.
- **Redis cache** — `http://example.com/` is fetched twice by the agent; the
  first populates the cache, the second is served from Redis (60 s TTL).
  `redis-cli --scan` / `info commandstats` shows one `set` and two `get`s.
- **Deny-by-default** — `http://www.example.com/` resolves to the same address
  but matches no rule, so Lightrail answers `403 egress_denied` and the agent
  reports the block instead of forcing its way out.

## The policy

`lightrail/config.yaml`:

| Destination | Rule |
|---|---|
| `ollama` | Allowed; NDJSON streaming passthrough |
| `mcp` | JSON-RPC envelope validated; PII masked both ways; `Authorization` injected from Vault |
| `api.openai.com` | TLS intercepted (`mitm_hosts`); `Authorization` injected from Vault; chat-completions request body schema-validated; SSE streamed |
| `example.com` | Allowed; responses cached in Redis for 60 s |
| anything else | **Denied** |

Note that `api.openai.com` configures **no response masking** — that is what
keeps its SSE stream incremental. Response body masking on a streaming rule
still works but buffers the stream event-by-event; see
[docs/masking.md](../../docs/masking.md).

## Trusting the demo CA

`agent` sets `SSL_CERT_FILE=/etc/lightrail/certs/ca.crt`. Other clients:

| Client | Trust setting |
|---|---|
| Python `httpx` / `openai` SDK | `SSL_CERT_FILE=/etc/lightrail/certs/ca.crt` |
| Python `requests` | `REQUESTS_CA_BUNDLE=/etc/lightrail/certs/ca.crt` |
| `curl` | `CURL_CA_BUNDLE=/etc/lightrail/certs/ca.crt` or `--cacert` |
| Node.js | `NODE_EXTRA_CA_CERTS=/etc/lightrail/certs/ca.crt` |
| Go | `SSL_CERT_FILE=/etc/lightrail/certs/ca.crt` |

The certificates in `certs/` are **demo-only** and checked in for
reproducibility: `ca.crt`/`ca.key` is the CA Lightrail uses to mint
per-host MITM leaves (EC P-256, PKCS#8), and `openai-mock.crt`/`.key` is the
mock server's self-signed certificate for `api.openai.com`. Never reuse them
outside the demo. To regenerate:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj '/CN=Lightrail LangChain Demo CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -out ca.crt
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out openai-mock.key
openssl req -x509 -new -key openai-mock.key -sha256 -days 3650 -subj '/CN=api.openai.com' \
  -addext 'subjectAltName=DNS:api.openai.com' -addext 'basicConstraints=critical,CA:FALSE' \
  -addext 'keyUsage=critical,digitalSignature' -addext 'extendedKeyUsage=serverAuth' -out openai-mock.crt
```

The sidecar runs as uid 65532 and must be able to read `ca.crt` and `ca.key`;
keep them world-readable (as checked in) in the demo.

## Files

| Path | Role |
|---|---|
| `docker-compose.yml` | Stack: mocks, Vault, Redis, Lightrail, redirect rules, agent |
| `lightrail/config.yaml` | Egress policy (validate with `go run ./cmd/lightrail-sidecar --validate --config examples/langchain/lightrail/config.yaml`) |
| `openai-mock/server.py` | OpenAI-compatible `/v1/chat/completions` over TLS with SSE streaming and scripted tool calls |
| `agent/agent.py` | Real LangChain + LangGraph agent (`ChatOpenAI`, `ChatOllama`, `create_agent`) |
| `agent/requirements.txt` | Pinned SDK versions used for the verified run |
| `agent/hosts` | Static names for the shared netns (`api.openai.com` → `openai-mock`) |
| `certs/` | Demo CA and TLS mock certificate (demo-only) |
| `../docker/mcp/server.py`, `../docker/ollama/server.py` | Reused MCP tool server and mock Ollama server |

## Tear down

```bash
docker compose -f examples/langchain/docker-compose.yml down -v
```
