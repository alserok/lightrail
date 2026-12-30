#!/usr/bin/env python3
"""A real LangChain + LangGraph + MCP agent behind Lightrail.

This uses the real Python SDKs a production agent would use:

  * `langchain_openai.ChatOpenAI` (the real `openai` Python SDK over httpx) to
    a HTTPS OpenAI-compatible endpoint. The model is a local mock, but the
    wire protocol, TLS and streaming are the real thing.
  * `langchain_ollama.ChatOllama` for Ollama's NDJSON streaming protocol.
  * `langchain_mcp_adapters` (`MultiServerMCPClient` / `load_mcp_tools`) with
    the official `mcp` SDK's Streamable HTTP transport to load tools from a
    real MCP server.
  * An explicit LangGraph `StateGraph` (`MessagesState`, a model node, a
    `ToolNode`, `tools_condition`, and an `InMemorySaver` checkpointer) for
    the tool-calling loop, streamed with `astream_events`.

It still knows nothing about Lightrail: no proxy variables, no sidecar
address. The only trust setting is the demo CA in SSL_CERT_FILE, because the
OpenAI endpoint is deliberately TLS-intercepted by policy (`mitm_hosts`).
"""

import asyncio
import gzip
import json
import os
import socket
import struct
import sys
import time
import urllib.error
import urllib.request
from importlib.metadata import version as pkg_version

from langchain_core.tools import tool
from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_mcp_adapters.tools import load_mcp_tools
from langchain_ollama import ChatOllama
from langchain_openai import ChatOpenAI
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://ollama:11434")
MCP_URL = os.environ.get("MCP_URL", "http://mcp:3000/mcp")
OPENAI_BASE_URL = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")
OPENAI_MODEL = os.environ.get("OPENAI_MODEL", "lightrail-openai-mock")

TASK = (
    "Answer these using your tools: 1) weather in Tokyo, "
    "2) echo an email and card number through the echo tool, "
    "3) what is http://example.com/ about (fetch it), "
    "4) fetch http://example.com/ a second time, "
    "5) try http://www.example.com/ and report exactly if it is blocked."
)


def text_of(value):
    """Flatten LangChain string / content-block values into plain text."""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        pieces = []
        for part in value:
            if isinstance(part, dict):
                pieces.append(str(part.get("text", "")))
            else:
                pieces.append(str(part))
        return "".join(pieces)
    content = getattr(value, "content", None)
    if content is not None and content is not value:
        return text_of(content)
    return str(value)


@tool
def http_get(url: str) -> str:
    """Fetch a URL over HTTP or HTTPS like curl and return the first bytes."""
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            return resp.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        detail = err.read(300).decode("utf-8", "replace")
        return f"request blocked: HTTP {err.code} {detail}"
    except Exception as err:  # noqa: BLE001 - surface failures to the model
        return f"request failed: {type(err).__name__}: {err}"


async def wait_for_mcp(client):
    """Wait for the MCP server through Lightrail and return initialize info."""
    for _ in range(30):
        try:
            info = await client.get_server_info(server_name="mcp")
            return info["mcp"]
        except Exception as err:  # noqa: BLE001 - demo code
            print(
                f"langchain: waiting for the mcp server ({err})",
                file=sys.stderr,
                flush=True,
            )
            await asyncio.sleep(2)
    raise SystemExit("langchain: the mcp server never became ready")


async def self_check(mcp_tools):
    """Deterministic policy checks through the MCP adapter and plain HTTP."""
    tools = {item.name: item for item in mcp_tools}
    if "echo" not in tools:
        raise SystemExit(f"langchain: MCP tools incomplete: {sorted(tools)}")

    print("langchain: policy self-check (valid + invalid MCP calls)")
    echoed = text_of(
        await tools["echo"].ainvoke(
            {"text": "email jane.doe@example.com, card 4111 1111 1111 1111"}
        )
    )
    print(f"langchain: valid call echoed back: {echoed}")
    if "jane.doe" in echoed or "@" in echoed or "4111 1111" in echoed:
        raise SystemExit("langchain: self-check FAILED: PII was not masked")
    print("langchain: masking ok: PII never reached the tool unmasked")

    data = json.dumps({"hello": "world"}).encode()
    req = urllib.request.Request(
        MCP_URL, data=data, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp.read()
        raise SystemExit("langchain: self-check FAILED: invalid call forwarded")
    except urllib.error.HTTPError as err:
        detail = err.read(200).decode("utf-8", "replace").strip()
        if "schema_validation_failed" not in detail:
            raise SystemExit(f"langchain: self-check FAILED: unexpected {detail}")
        print(f"langchain: invalid call blocked: {detail}")

    denied = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "delete_all", "arguments": {"confirm": True}},
        }
    ).encode()
    req = urllib.request.Request(
        MCP_URL, data=denied, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp.read()
        raise SystemExit("langchain: self-check FAILED: denied tool was forwarded")
    except urllib.error.HTTPError as err:
        detail = err.read(200).decode("utf-8", "replace").strip()
        if "tool_denied" not in detail:
            raise SystemExit(f"langchain: self-check FAILED: unexpected {detail}")
        print(f"langchain: MCP tool policy blocked delete_all: {detail}")


def http_call(url, *, method="GET", headers=None, data=None, timeout=30):
    """Issue a request through the transparent sidecar and return status/headers/body."""
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.headers, err.read()


def error_code(body):
    try:
        return json.loads(body).get("error", {}).get("code", "")
    except ValueError:
        return ""


def dns_query(name, port):
    """Send a minimal UDP A query to the policy DNS proxy; return (rcode, answer_count)."""
    query_id = 0x4C52
    qname = b"".join(
        len(label).to_bytes(1, "little") + label.encode()
        for label in name.rstrip(".").split(".")
    ) + b"\x00"
    packet = (
        struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
        + qname
        + struct.pack("!HH", 1, 1)
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(packet, ("127.0.0.1", int(port)))
        response, _ = sock.recvfrom(4096)
    if len(response) < 12:
        raise SystemExit("langchain: DNS proxy returned a short response")
    flags, ancount = struct.unpack("!HH", response[2:6])
    return flags & 0x000F, ancount


def run_edge_checks():
    """Exercise the Docker demo's non-LLM policy paths end to end."""
    base = OLLAMA_URL.rstrip("/")

    # Response schema + response PII masking + Redis cache of the masked body.
    status, _, body = http_call(f"{base}/demo/structured")
    first = json.loads(body)
    if status != 200:
        raise SystemExit(f"langchain: structured response failed: {status} {body!r}")
    if (
        "jane.doe" in first.get("email", "")
        or "example.com" in first.get("email", "")
        or "@" in first.get("email", "")
    ):
        raise SystemExit(f"langchain: response PII was not masked: {first}")
    status2, _, body2 = http_call(f"{base}/demo/structured")
    second = json.loads(body2)
    if status2 != 200 or "jane.doe" in second.get("email", ""):
        raise SystemExit(f"langchain: cached response failed/masked: {status2} {second}")
    if first.get("email") != second.get("email"):
        raise SystemExit("langchain: cached response differs from masked response")
    print(
        "langchain: response schema + response masking + cache ok: "
        f"email={first.get('email')!r} (second call served masked)"
    )

    # Response schema failure is fail-closed with 502 response_schema_failed.
    status, _, body = http_call(f"{base}/demo/bad-response")
    if status != 502 or error_code(body) != "response_schema_failed":
        raise SystemExit(
            f"langchain: bad response was not rejected: {status} {body!r}"
        )
    print("langchain: response_schema failure blocked: 502 response_schema_failed")

    # Per-tenant token bucket: burst 2 for tenant-a, independent quota for tenant-b.
    url = f"{base}/demo/rate-limited"
    statuses = []
    third_body = b""
    for _ in range(3):
        status, _, third_body = http_call(url, headers={"X-Tenant": "tenant-a"})
        statuses.append(status)
    if statuses != [200, 200, 429] or error_code(third_body) != "rate_limited":
        raise SystemExit(
            f"langchain: rate limit check failed: statuses={statuses} body={third_body!r}"
        )
    other_status, _, _ = http_call(url, headers={"X-Tenant": "tenant-b"})
    if other_status != 200:
        raise SystemExit(
            f"langchain: rate limit leaked across tenants: tenant-b got {other_status}"
        )
    print(
        "langchain: per-tenant rate limit ok: tenant-a="
        f"{statuses}, tenant-b={other_status}"
    )

    # gzip request decode under max_request_bytes; gzip response decode because
    # response_schema needs plaintext.
    compressed = gzip.compress(json.dumps({"message": "compressed hello"}).encode())
    status, headers, body = http_call(
        f"{base}/demo/compressed",
        method="POST",
        headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
        data=compressed,
    )
    if status != 200:
        raise SystemExit(f"langchain: compressed exchange failed: {status} {body!r}")
    if headers.get("Content-Encoding"):
        raise SystemExit(
            f"langchain: decoded response still had Content-Encoding: {headers.get('Content-Encoding')}"
        )
    decoded = json.loads(body)
    if (
        decoded.get("received") != "compressed hello"
        or decoded.get("request_encoding") != "identity"
    ):
        raise SystemExit(f"langchain: compressed exchange mismatch: {decoded}")
    print(
        "langchain: compressed request decode + gzip response decode ok: "
        f"received={decoded.get('received')!r}, request_encoding={decoded.get('request_encoding')!r}"
    )

    # Incremental line masking of an NDJSON stream: the first line must arrive
    # before the mock finishes pacing the later lines, and every email is masked.
    start = time.perf_counter()
    first_line_at = None
    stream_text = ""
    with urllib.request.urlopen(f"{base}/demo/stream-mask", timeout=30) as resp:
        while True:
            line = resp.readline()
            if not line:
                break
            if first_line_at is None:
                first_line_at = time.perf_counter() - start
            stream_text += line.decode("utf-8", "replace")
    total = time.perf_counter() - start
    if "jane.doe" in stream_text or "@" in stream_text:
        raise SystemExit(
            f"langchain: streaming response PII was not masked: {stream_text!r}"
        )
    if first_line_at is None or first_line_at > 0.5:
        raise SystemExit(
            f"langchain: masked stream first line arrived after {first_line_at}s"
        )
    print(
        "langchain: incremental stream masking ok: first line after "
        f"{first_line_at * 1000:.0f} ms, rest over {(total - first_line_at) * 1000:.0f} ms"
    )

    # Destination/SSRF policy: a configured rule for the cloud metadata IP is
    # still blocked by destination binding/link-local rules.
    status, _, body = http_call("http://169.254.169.254/latest/meta-data/")
    if status != 403 or error_code(body) != "destination_denied":
        raise SystemExit(
            f"langchain: metadata destination was not blocked: {status} {body!r}"
        )
    print("langchain: destination/SSRF policy blocked 169.254.169.254 metadata")

    # DNS name deny list applies even though the host resolves via /etc/hosts.
    status, _, body = http_call("http://blocked.example/")
    if status != 403 or error_code(body) != "destination_denied":
        raise SystemExit(
            f"langchain: DNS-denied host was not blocked: {status} {body!r}"
        )
    print("langchain: DNS policy blocked blocked.example")

    # Optional policy-aware DNS proxy checks (Compose enables the proxy; the
    # Kubernetes policy leaves client DNS to cluster DNS).
    dns_port = os.environ.get("DNS_PROXY_PORT")
    if dns_port:
        rcode, answers = dns_query("example.com", dns_port)
        if rcode != 0 or answers < 1:
            raise SystemExit(
                f"langchain: DNS proxy blocked allowed example.com: rcode={rcode} answers={answers}"
            )
        rcode, _ = dns_query("blocked.example", dns_port)
        if rcode != 3:
            raise SystemExit(
                f"langchain: DNS proxy did not deny blocked.example: rcode={rcode}"
            )
        rcode, _ = dns_query("ollama", dns_port)
        if rcode != 3:
            raise SystemExit(
                f"langchain: DNS proxy did not block private answer/rebinding: rcode={rcode}"
            )
        print(
            "langchain: DNS proxy policy ok: example.com allowed, "
            "blocked.example denied, private answer for ollama blocked"
        )


def chunk_text(chunk):
    return text_of(getattr(chunk, "content", ""))


def print_versions():
    for pkg in (
        "langchain",
        "langchain-core",
        "langchain-openai",
        "langchain-ollama",
        "langchain-mcp-adapters",
        "mcp",
        "langgraph",
        "openai",
        "ollama",
        "httpx",
    ):
        try:
            print(f"langchain: {pkg} {pkg_version(pkg)}")
        except Exception:  # noqa: BLE001
            pass


async def run_ollama_stream():
    """Prove NDJSON streaming through Lightrail with LangChain's ChatOllama."""
    print("langchain: ChatOllama NDJSON streaming test (http://ollama:11434)")
    llm = ChatOllama(model="lightrail-mock", base_url=OLLAMA_URL, temperature=0)
    start = time.perf_counter()
    first = None
    texts = []
    events = 0
    async for chunk in llm.astream("Say hello in one sentence."):
        events += 1
        if first is None:
            first = time.perf_counter() - start
        text = chunk_text(chunk)
        if text:
            texts.append(text)
    total = time.perf_counter() - start
    answer = "".join(texts)
    print(
        f"langchain: ChatOllama: first chunk after {first * 1000:.0f} ms, "
        f"{events} chunks over {total * 1000:.0f} ms "
        f"({(total - first):.2f}s of streaming after first chunk)"
    )
    print(f"langchain: ChatOllama answer: {answer}")
    if not answer:
        raise SystemExit("langchain: ChatOllama returned no text")
    if total - first < 0.1:
        print(
            "langchain: WARNING: chunks arrived all at once "
            "(response may have been buffered)",
            flush=True,
        )


def build_langgraph_agent(llm, tools):
    """Build an explicit LangGraph tool-calling agent with a checkpointer."""
    model_with_tools = llm.bind_tools(tools)

    async def call_model(state: MessagesState):
        response = await model_with_tools.ainvoke(state["messages"])
        return {"messages": [response]}

    builder = StateGraph(MessagesState)
    builder.add_node("model", call_model)
    builder.add_node("tools", ToolNode(tools))
    builder.add_edge(START, "model")
    builder.add_conditional_edges(
        "model",
        tools_condition,
        {"tools": "tools", END: END},
    )
    builder.add_edge("tools", "model")
    return builder.compile(checkpointer=InMemorySaver())


async def run_langgraph_agent(mcp_tools):
    """Stream an explicit LangGraph agent whose MCP tools came from langchain-mcp-adapters."""
    print(f"langchain: LangGraph StateGraph agent -> {OPENAI_BASE_URL}")
    llm = ChatOpenAI(
        model=OPENAI_MODEL,
        base_url=OPENAI_BASE_URL,
        api_key="sk-lightrail-demo-placeholder",  # overwritten by Lightrail
        streaming=True,
        temperature=0,
        max_retries=1,
    )
    tools = [*mcp_tools, http_get]
    agent = build_langgraph_agent(llm, tools)
    nodes = sorted(agent.get_graph().nodes)
    print(f"langchain: compiled LangGraph graph nodes = {nodes}")
    print(
        "langchain: tools offered to model = "
        f"{sorted(item.name for item in tools)}"
    )

    thread_id = "lightrail-demo"
    config = {"configurable": {"thread_id": thread_id}}
    runs = {}
    call_order = []
    final_text = ""
    async for event in agent.astream_events(
        {"messages": [{"role": "user", "content": TASK}]},
        config=config,
        version="v2",
    ):
        kind = event.get("event")
        run_id = str(event.get("run_id"))
        now = time.perf_counter()

        if kind == "on_chat_model_start":
            runs[run_id] = {
                "start": now,
                "first": None,
                "chunks": 0,
                "text": [],
                "tool_calls": 0,
            }
            call_order.append(run_id)
        elif kind == "on_chat_model_stream":
            state = runs.setdefault(
                run_id,
                {"start": now, "first": None, "chunks": 0, "text": [], "tool_calls": 0},
            )
            if state["first"] is None:
                state["first"] = now - state["start"]
            state["chunks"] += 1
            chunk = event["data"]["chunk"]
            state["text"].append(chunk_text(chunk))
            if getattr(chunk, "tool_call_chunks", None):
                state["tool_calls"] += 1
        elif kind == "on_chat_model_end":
            state = runs.get(run_id)
            if state is not None:
                total = now - state["start"]
                text = "".join(state["text"])
                call_no = call_order.index(run_id) + 1
                first = (state["first"] or 0) * 1000
                print(
                    f"langchain: LangGraph model call {call_no}: first chunk after "
                    f"{first:.0f} ms, {state['chunks']} chunks over "
                    f"{total * 1000:.0f} ms ({total - (state['first'] or 0):.2f}s "
                    "of streaming after first chunk)"
                )
                if text:
                    final_text = text
                elif state["tool_calls"]:
                    output = event["data"].get("output")
                    calls = getattr(output, "tool_calls", None) or []
                    print(
                        f"langchain: LangGraph model call {call_no}: "
                        f"requested {len(calls)} tool call(s): "
                        f"{[c.get('name') for c in calls]}"
                    )
        elif kind == "on_tool_start":
            print(f"langchain: tool -> {event.get('name')}({event['data'].get('input')})")
        elif kind == "on_tool_end":
            output = event["data"].get("output")
            content = text_of(getattr(output, "content", output))
            print(f"langchain: tool <- {event.get('name')}: {content[:180]}")

    print("langchain: LangGraph final answer:")
    print(final_text)

    snapshot = await agent.aget_state(config)
    print(
        f"langchain: LangGraph checkpoint persisted "
        f"{len(snapshot.values.get('messages', []))} messages for thread {thread_id}"
    )

    # Final streaming call must show incremental delivery: if the first chunk
    # only arrived after the full upstream stream finished, the proxy buffered.
    if call_order:
        last = runs[call_order[-1]]
        total = time.perf_counter() - last["start"]
        first = last["first"] or 0
        if total - first < 0.5:
            print(
                "langchain: WARNING: final answer chunks arrived all at once "
                "(response may have been buffered)",
                flush=True,
            )
    if not final_text:
        raise SystemExit("langchain: agent produced no final answer")


async def main():
    print_versions()

    # Real LangChain MCP adapter, official MCP SDK Streamable HTTP transport.
    client = MultiServerMCPClient(
        {
            "mcp": {
                "transport": "streamable_http",
                "url": MCP_URL,
            }
        }
    )

    info = await wait_for_mcp(client)
    print(
        "langchain: MCP Streamable HTTP initialize ok: "
        f"{info.serverInfo.name} {info.serverInfo.version}"
    )

    async with client.session("mcp") as session:
        mcp_tools = await load_mcp_tools(session)
        print(
            "langchain: MCP tools loaded via langchain-mcp-adapters: "
            f"{sorted(item.name for item in mcp_tools)}"
        )
        await self_check(mcp_tools)
        run_edge_checks()
        await run_ollama_stream()
        await run_langgraph_agent(mcp_tools)

    print("langchain: demo complete")


if __name__ == "__main__":
    asyncio.run(main())
