# Real LangChain + LangGraph + MCP agent behind a transparent Lightrail sidecar

> Kubernetes counterpart: [`examples/agent-k8s/`](../agent-k8s/)
> deploys the same agent, policy controls, Vault, and Redis as Deployments,
> Services, and a one-shot seed Job.

This stack runs the **real Python SDKs** a production LLM agent ships with,
all behind a transparent Lightrail egress sidecar that owns the shared network
namespace:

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

The model and tool endpoints are deterministic local mocks speaking the same
wire protocols (fast, offline, reproducible), but every request goes through
the real clients, real TLS, real MCP Streamable HTTP, real SSE/NDJSON framing
and real streaming. Secrets come from HashiCorp Vault and responses are cached
in Redis.

```
            shared network namespace (the agent cannot tell)
  ┌──────────────────────────────────────────────────────────────┐
  │  LangChain/LangGraph + MCP agent                              │
  │    ChatOpenAI ──HTTPS api.openai.com──▶ TLS MITM, schema,     │
  │                                         Vault Authorization ──┼──▶ openai-mock (TLS)
  │    ChatOllama ──HTTP ollama:11434──────▶ NDJSON passthrough ──┼──▶ ollama mock
  │    MCP tools  ──HTTP mcp:3000/mcp──────▶ schema + mask + Vault┼──▶ mcp server (MCP SDK)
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
docker compose -f examples/agent-docker/docker-compose.yml up --build
```

The one-shot `agent` service exits 0 when finished. Follow its log:

```bash
docker compose -f examples/agent-docker/docker-compose.yml logs -f agent
```

Useful side logs for the wire-level proof:

```bash
docker compose -f examples/agent-docker/docker-compose.yml logs mcp openai-mock
```

**Linux only** (kernel nftables for `--install-redirect`, plus
`SO_ORIGINAL_DST`).

## What it proves

Representative output (timings and minor formatting vary per run):

```
langchain: langchain 1.7.1
langchain: langchain-core 1.9.7
langchain: langchain-openai 1.8.11
langchain: langchain-ollama 1.2.0
langchain: langchain-mcp-adapters 0.3.2
langchain: mcp 1.30.0
langchain: langgraph 1.3.6
langchain: openai 3.76.1
langchain: ollama 0.6.5
langchain: httpx 0.29.0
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
langchain: DNS proxy policy ok: example.com allowed, blocked.example denied, private answer for ollama blocked
langchain: ChatOllama NDJSON streaming test (http://ollama:11434)
langchain: ChatOllama: first chunk after 46 ms, 6 chunks over 289 ms (0.24s of streaming after first chunk)
langchain: ChatOllama answer: Hello from the mock Ollama server. This answer is streamed as newline-delimited JSON.
langchain: LangGraph StateGraph agent -> https://api.openai.com/v1
langchain: compiled LangGraph graph nodes = ['__end__', '__start__', 'model', 'tools']
langchain: tools offered to model = ['delete_all', 'echo', 'get_weather', 'http_get', 'server_time']
langchain: LangGraph model call 1: first chunk after 85 ms, 18 chunks over 452 ms (0.37s of streaming after first chunk)
langchain: LangGraph model call 1: requested 5 tool call(s): ['get_weather', 'echo', 'http_get', 'http_get', 'http_get']
langchain: tool -> get_weather({'city': 'Tokyo'})
langchain: tool -> echo({'text': 'email jane.doe@example.com, card 4111 1111 1111 1111'})
langchain: tool -> http_get({'url': 'http://example.com/'})
langchain: tool -> http_get({'url': 'http://example.com/'})
langchain: tool -> http_get({'url': 'http://www.example.com/'})
langchain: tool <- get_weather: Tokyo: 21C, clear skies (demo data)
langchain: tool <- http_get: request blocked: HTTP 403 {"error":{"code":"egress_denied",...}}
langchain: tool <- echo: email ****.com, card ****1111
langchain: tool <- http_get: <!doctype html>...<title>Example Domain</title>...
langchain: LangGraph model call 2: first chunk after 66 ms, 28 chunks over 3646 ms (3.58s of streaming after first chunk)
langchain: LangGraph final answer:
Weather in Tokyo: ... The echo tool came back masked: ... (the repeat came from the Redis cache) ... blocked ...
langchain: LangGraph checkpoint persisted 8 messages for thread lightrail-demo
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
upstream with SNI `api.openai.com`. The upstream leg verifies the mock's
CA-signed certificate and presents the demo client certificate (mTLS, required
by `openai-mock`). The mock confirms what actually arrived:

```
openai-mock: POST /v1/chat/completions model=lightrail-openai-mock stream=True messages=1 tools=4 Authorization='Bearer demo-api-token-value'
```

### 2. Real LangChain MCP adapter over Streamable HTTP

`agent.py` does not hand-roll JSON-RPC. It creates a
`MultiServerMCPClient` with a `streamable_http` connection to
`http://mcp:3000/mcp`, initializes a real MCP session, calls `tools/list`, and
converts the MCP tools into LangChain tools with `load_mcp_tools`. The
`mcp` container is a real MCP server using the official Python SDK:

- MCP `initialize` / `tools/list` / `tools/call` are spoken over the standard
  Streamable HTTP transport by the official MCP client inside
  `langchain-mcp-adapters`.
- The server runs in stateless **JSON-response** mode, so each MCP exchange is
  one `POST /mcp` with one JSON-RPC body and one `application/json` reply.
  That keeps every MCP message a single schema-validatable, maskable body as it
  crosses Lightrail — no separate GET SSE control stream or DELETE teardown to
  exempt from the rule.
- Lightrail validates every JSON-RPC body against the MCP rule's JSON Schema,
  masks PII in both directions, and injects `Authorization: Bearer …` from
  Vault before the request reaches the server.
- `mcp_policy` allows only the MCP methods the adapter needs and the tools
  `get_weather`, `server_time`, and `echo`; the server also exposes a
  `delete_all` tool, and a direct `tools/call` for it is rejected by Lightrail
  with `403 tool_denied` before the request leaves the sidecar.

The self-check through the real adapter shows request masking (`echo` receives
`email ****.com, card ****1111`), and an invalid MCP body or denied
`delete_all` call sent directly to `http://mcp:3000/mcp` is rejected by
Lightrail before reaching the server. Check
`docker compose … logs mcp` for the wire-level bodies and injected header:

```
mcp: request carried injected Authorization: Bearer demo-api-token-value
mcp: request body: {"id":...,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"text":"email ****.com, card ****1111"},"name":"echo"}}
```

### 3. Incremental streaming (SSE and NDJSON)

The mocks pace their output (OpenAI SSE ~150 ms per chunk, Ollama NDJSON
~80 ms per line). If Lightrail buffered the response, `astream` would see the
first chunk only after the whole delay. Instead the first chunk arrives in
tens of milliseconds and the remaining chunks keep arriving over the rest of
the response — the "streaming after first chunk" numbers above. SSE
(`text/event-stream`) and NDJSON (`application/x-ndjson`) both take the
incremental path; the mock OpenAI endpoint's second turn streams its final
answer over ~3.5 s while the first chunk is delivered after ~66 ms.

### 4. LangGraph tool loop and policy features

`agent.py` builds the tool loop directly with LangGraph: a `StateGraph` over
`MessagesState` with a model node, a `ToolNode` for the MCP and local tools,
conditional routing via `tools_condition`, and an `InMemorySaver` checkpointer
for thread `lightrail-demo`. After streaming, it reads the saved checkpoint
back with `aget_state` to show the conversation state persisted in the graph.

Tool calls issue real HTTP requests through the shared namespace:

- **MCP tools** — `get_weather`, `server_time`, and `echo` are loaded from
  the MCP server via `langchain-mcp-adapters`; their JSON-RPC bodies are
  schema-validated, PII is masked both ways, and `Authorization: Bearer …` is
  injected from Vault. The invalid MCP call is rejected before reaching the
  server.
- **Redis cache** — `http://example.com/` is fetched twice by the agent; the
  first populates the cache, the second is served from Redis (60 s TTL).
  `redis-cli --scan` / `info commandstats` shows one `set` and two `get`s.
- **Deny-by-default** — `http://www.example.com/` resolves to the same address
  but matches no rule, so Lightrail answers `403 egress_denied` and the agent
  reports the block instead of forcing its way out.
- **Local tool** — `http_get` remains a plain LangChain `@tool` in the agent,
  proving MCP and hand-written tools share the same LangGraph agent and the
  same transparent egress path.

### 5. Policy self-checks for the new controls

Before the LangGraph run, `run_edge_checks()` exercises the remaining policy
features through the same sidecar using deterministic `/demo/*` routes on the
Ollama mock (listed ahead of the catch-all `ollama` rule so the first matching
rule wins):

- **Request match, response schema, masked cache**: `GET /demo/structured`
  matches a method+path rule, validates the upstream JSON with
  `response_schema`, masks the email in the response, and caches the already
  masked body in Redis. `GET /demo/bad-response` fails `response_schema` and is
  rejected with `502 response_schema_failed`.
- **Per-tenant rate limit**: `GET /demo/rate-limited` uses a token bucket
  (`burst: 2`, slow refill) partitioned by `X-Tenant`; tenant-a gets
  `[200, 200, 429]` while tenant-b still gets `200`.
- **Compressed bodies**: `POST /demo/compressed` sends a gzip request body;
  Lightrail decodes it for schema validation and forwards plaintext. The mock
  returns a gzip response that Lightrail decodes for `response_schema`, then
  forwards uncompressed (no `Content-Encoding`).
- **Incremental stream masking**: `GET /demo/stream-mask` returns paced NDJSON
  containing emails. The first masked line arrives before the mock finishes
  the stream, and no email or `@` survives.
- **Destination/SSRF and DNS policy**: a rule for `169.254.169.254` still fails
  the metadata guard with `403 destination_denied`; `blocked.example` has a
  rule but is denied by `dns.denied_domains`. The Compose DNS proxy on port
  1053 allows `example.com`, denies `blocked.example` (NXDOMAIN), and blocks
  the private Docker answer for `ollama` (rebinding protection). Docker's
  embedded DNS (`127.0.0.11`) is loopback and exempt from the redirect, so the
  demo queries the proxy directly; production deployments point
  `resolv.conf` at a non-loopback policy listener.
- **MCP tool policy**: `delete_all` is denied by `mcp_policy` with
  `403 tool_denied` (see section 2).
- **Secret lifecycle and audit**: both Vault bindings are scoped by request
  `match` and use `ttl: 20s`, `refresh_before: 5s`, `stale_ttl: 30s`, so the
  demo exercises cached secrets and background refresh with single-flight
  collapse and fail-closed fallback outside the grace window. `audit.enabled`
  logs every request outcome and secret injection; Prometheus metrics are
  exposed on `127.0.0.1:9090/metrics`.
- **OpenTelemetry tracing and metrics**: Lightrail exports `lightrail.proxy`
  spans and runtime/request metrics over OTLP/gRPC to the bundled
  `otel-collector` service (`sample_ratio: 1.0`). The collector's debug
  exporter logs the received spans (including trace/span IDs matching audit
  logs) and metric points; Prometheus scraping remains enabled alongside OTLP
  push.

Inspect those in the sidecar logs and from the host:

```bash
docker compose -f examples/agent-docker/docker-compose.yml logs -f lightrail
docker compose -f examples/agent-docker/docker-compose.yml logs otel-collector
curl -s http://127.0.0.1:9090/metrics | grep lightrail_
```

## The policy

`lightrail/config.yaml`:

| Destination | Rule |
|---|---|
| `ollama` `/demo/*` | Method+path matched self-check rules: response schema, response masking, Redis cache, response-schema failure, per-tenant rate limit, gzip request/response decoding, incremental NDJSON stream masking |
| `ollama` | Allowed; destination bound to its resolved private address (`allow_private_networks: true`); NDJSON streaming passthrough |
| `mcp` | `POST /mcp` only; JSON-RPC envelope schema validated; PII masked both ways; `mcp_policy` method/tool allow and deny lists (`delete_all` denied); `Authorization` injected from Vault; destination-bound |
| `api.openai.com` | TLS intercepted (`mitm_hosts`); upstream certificate verified against the demo CA (`upstream_tls.ca_cert`) with a client certificate for mTLS; `Authorization` injected from Vault; chat-completions request body schema-validated; SSE streamed; destination-bound |
| `example.com` | Allowed; responses cached in Redis for 60 s; public destination only; passes DNS allowlist |
| `blocked.example` | Rule exists, but `dns.denied_domains` rejects it with `403 destination_denied` |
| `169.254.169.254` | Rule exists, but metadata/SSRF destination checks reject it with `403 destination_denied` |
| anything else | **Denied** |

Every parsed rule defaults to fail-closed destination binding (original
destination must match an address the host resolves to and pass SSRF checks)
and verified upstream TLS; the demo rules opt into private Docker/loopback
addresses explicitly and trust the demo CA for the TLS mock. Global `audit`
logging, the Prometheus endpoint, DNS policy plus the optional DNS proxy, and
secret binding `match`/TTL/refresh/stale settings are enabled in the same
config. `api.openai.com` configures **no response masking**, keeping its SSE
stream incremental; see
[docs/masking.md](../../docs/masking.md) for how response body masking works
incrementally on streams. The MCP rule runs in JSON-response mode, so its
bidirectional masking stays a simple buffered JSON transform.

## HashiCorp Vault and Redis

- **Vault** (`hashicorp/vault:1.17`, dev mode) stores
  `secret/lightrail/api-token` with `value=demo-api-token-value`. The one-shot
  `vault-seed` service writes it before Lightrail starts. Lightrail resolves
  `vault://secret/data/lightrail/api-token#value` at request time for both the
  `mcp` and `api.openai.com` bindings and overwrites the outbound
  `Authorization` header; neither the agent nor its environment contains the
  token.
- **Redis** (`redis:7-alpine`) is selected with `cache.backend: redis` and
  stores cached response bodies for rules with `cache_ttl` (`example.com`,
  60 s). Response masking runs before cache storage, and streams are never
  cached.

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
per-host MITM leaves (EC P-256, PKCS#8); `openai-mock.crt`/`.key` is the mock
server's CA-signed certificate for `api.openai.com`; and
`lightrail-client.crt`/`.key` is the CA-signed client certificate Lightrail
presents for mTLS. Never reuse them outside the demo. To regenerate:

```sh
# Demo CA
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj '/CN=Lightrail LangChain Demo CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -out ca.crt

# Server certificate signed by the demo CA
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out openai-mock.key
openssl req -new -key openai-mock.key -subj '/CN=api.openai.com' -out openai-mock.csr
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
  'extendedKeyUsage=serverAuth' 'subjectAltName=DNS:api.openai.com' > openai-mock.ext
openssl x509 -req -in openai-mock.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 3650 -sha256 -extfile openai-mock.ext -out openai-mock.crt

# Client certificate for Lightrail mTLS (clientAuth)
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out lightrail-client.key
openssl req -new -key lightrail-client.key -subj '/CN=lightrail-client' -out lightrail-client.csr
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
  'extendedKeyUsage=clientAuth' > lightrail-client.ext
openssl x509 -req -in lightrail-client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 3650 -sha256 -extfile lightrail-client.ext -out lightrail-client.crt
```

The Kubernetes example uses the same recipe but puts `DNS:openai-mock` and
`DNS:api.openai.com` (plus the Service DNS names) in `openai-mock.crt`.

The sidecar runs as uid 65532 and must be able to read `ca.crt`, `ca.key`, and
the client certificate/key; keep them world-readable (as checked in) in the
demo. The mock requires `lightrail-client.crt`, which is why its healthcheck
and the Kubernetes readiness probe present that certificate.

## Files

This example is self-contained; every service it runs lives under
`examples/agent-docker/`.

| Path | Role |
|---|---|
| `docker-compose.yml` | Stack: OpenAI/Ollama/MCP servers, Vault + seed, Redis, Lightrail, redirect rules, agent |
| `lightrail/config.yaml` | Egress policy (validate with `go run ./cmd/lightrail --validate --config examples/agent-docker/lightrail/config.yaml`) |
| `openai-mock/server.py` | OpenAI-compatible `/v1/chat/completions` over TLS with SSE streaming, scripted tool calls, and required mTLS client certificates |
| `ollama/server.py` | Deterministic mock Ollama `/api/chat` with NDJSON streaming, plus `/demo/*` policy self-check routes |
| `mcp/server.py` | Real MCP server (official Python MCP SDK) over stateless Streamable HTTP JSON responses, including the policy-denied `delete_all` tool |
| `mcp/Dockerfile`, `mcp/requirements.txt` | MCP server image with `mcp==1.30.0` |
| `agent/agent.py` | Real LangChain + explicit LangGraph `StateGraph` + `langchain-mcp-adapters` agent (`ChatOpenAI`, `ChatOllama`, `ToolNode`, `InMemorySaver`, `MultiServerMCPClient`) |
| `agent/requirements.txt` | Pinned SDK versions used for the verified run |
| `agent/hosts` | Static names for the shared netns, including `blocked.example` for the DNS policy self-check (`api.openai.com` → `openai-mock`, `mcp`, `ollama`) |
| `certs/` | Demo CA, CA-signed TLS mock certificate, and Lightrail mTLS client certificate (demo-only) |

## Tear down

```bash
docker compose -f examples/agent-docker/docker-compose.yml down -v
```
