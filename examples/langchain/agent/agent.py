#!/usr/bin/env python3
"""A real LangChain + LangGraph tool-calling agent behind Lightrail.

Unlike the dependency-free agent in examples/docker, this one uses the real
SDKs a production agent would use:

  * `langchain_openai.ChatOpenAI` (the real `openai` Python SDK over httpx) to
    a HTTPS OpenAI-compatible endpoint. The model is a local mock, but the
    wire protocol, TLS and streaming are the real thing.
  * `langchain_ollama.ChatOllama` for Ollama's NDJSON streaming protocol.
  * LangChain v1's `langchain.agents.create_agent` (which compiles to a
    LangGraph state graph) for the tool-calling loop, streamed with
    `astream_events`.

It still knows nothing about Lightrail: no proxy variables, no sidecar
address. The only trust setting is the demo CA in SSL_CERT_FILE, because the
OpenAI endpoint is deliberately TLS-intercepted by policy (`mitm_hosts`).
"""

import asyncio
import itertools
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from importlib.metadata import version as pkg_version

from langchain.agents import create_agent
from langchain_core.tools import tool
from langchain_ollama import ChatOllama
from langchain_openai import ChatOpenAI

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://ollama:11434")
MCP_URL = os.environ.get("MCP_URL", "http://mcp:3000")
OPENAI_BASE_URL = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")
OPENAI_MODEL = os.environ.get("OPENAI_MODEL", "lightrail-openai-mock")

TASK = (
    "Answer these using your tools: 1) weather in Tokyo, "
    "2) echo an email and card number through the echo tool, "
    "3) what is http://example.com/ about (fetch it), "
    "4) fetch http://example.com/ a second time, "
    "5) try http://www.example.com/ and report exactly if it is blocked."
)

_ids = itertools.count(1)
_ids_lock = threading.Lock()


def next_id():
    with _ids_lock:
        return next(_ids)


def post_json(url, payload, timeout):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode()
        return json.loads(body) if body else None


def retry(fn, what, attempts=30, delay=2.0):
    for _ in range(attempts):
        try:
            return fn()
        except Exception as err:  # noqa: BLE001 - demo code
            print(f"langchain: waiting for {what} ({err})", file=sys.stderr, flush=True)
            time.sleep(delay)
    raise SystemExit(f"langchain: {what} never became ready")


def mcp_call(method, params=None, msg_id=None):
    payload = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        payload["params"] = params
    if msg_id is not None:
        payload["id"] = msg_id
    return post_json(MCP_URL, payload, timeout=30)


def mcp_tool(name, arguments):
    reply = mcp_call(
        "tools/call",
        {"name": name, "arguments": arguments},
        msg_id=next_id(),
    )
    return "\n".join(
        part.get("text", "") for part in reply["result"].get("content", [])
    )


@tool
def get_weather(city: str) -> str:
    """Get the current weather for a city via the MCP tool server."""
    return mcp_tool("get_weather", {"city": city})


@tool
def echo(text: str) -> str:
    """Echo the text back via the MCP tool server (proves request masking)."""
    return mcp_tool("echo", {"text": text})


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


def self_check():
    """Deterministic policy checks through plain HTTP to the MCP server."""
    print("langchain: policy self-check (valid + invalid MCP calls)")
    reply = mcp_call(
        "tools/call",
        {
            "name": "echo",
            "arguments": {
                "text": "email jane.doe@example.com, card 4111 1111 1111 1111"
            },
        },
        msg_id=next_id(),
    )
    echoed = "\n".join(
        part.get("text", "") for part in reply["result"].get("content", [])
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


def chunk_text(chunk):
    content = getattr(chunk, "content", "")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        pieces = []
        for part in content:
            if isinstance(part, dict):
                pieces.append(part.get("text", ""))
            else:
                pieces.append(str(part))
        return "".join(pieces)
    return ""


def print_versions():
    for pkg in (
        "langchain",
        "langchain-core",
        "langchain-openai",
        "langchain-ollama",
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
    # These print statements cover the SDK behaviours this demo exists to
    # prove: NDJSON arrives incrementally, tool calls work, the MITM endpoint
    # streams SSE incrementally, and policy features still apply.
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


async def run_langgraph_agent():
    """Stream a LangGraph ReAct agent against the TLS-intercepted OpenAI mock."""
    print(f"langchain: LangChain agent -> {OPENAI_BASE_URL} (LangGraph runtime)")
    llm = ChatOpenAI(
        model=OPENAI_MODEL,
        base_url=OPENAI_BASE_URL,
        api_key="sk-lightrail-demo-placeholder",  # overwritten by Lightrail
        streaming=True,
        temperature=0,
        max_retries=1,
    )
    agent = create_agent(llm, [get_weather, echo, http_get])
    nodes = sorted(agent.get_graph().nodes)
    print(f"langchain: compiled agent graph nodes = {nodes}")

    runs = {}
    call_order = []
    final_text = ""
    async for event in agent.astream_events(
        {"messages": [{"role": "user", "content": TASK}]}, version="v2"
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
            content = getattr(output, "content", output)
            if isinstance(content, list):
                content = " ".join(str(part) for part in content)
            print(f"langchain: tool <- {event.get('name')}: {str(content)[:180]}")

    print("langchain: LangGraph final answer:")
    print(final_text)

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

    # Perform the MCP handshake and make sure the tool server is up.
    retry(
        lambda: (
            mcp_call(
                "initialize",
                {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "lightrail-langchain-demo", "version": "1.0"},
                },
                msg_id=next_id(),
            ),
            mcp_call("notifications/initialized"),
            mcp_call("tools/list", {}, msg_id=next_id()),
        ),
        "the mcp server",
    )

    self_check()
    await run_ollama_stream()
    await run_langgraph_agent()
    print("langchain: demo complete")


if __name__ == "__main__":
    asyncio.run(main())
