#!/usr/bin/env python3
"""A tiny tool-calling agent.

It reasons with an LLM (a real Ollama model or the demo's scripted mock) and
uses two kinds of tools:

  * tools discovered from an MCP server (JSON-RPC over HTTP), and
  * a built-in "http_get" tool that fetches URLs, like `curl <url>`.

The point of the demo is what this file does NOT contain: no proxy
environment variables, no sidecar address, nothing that reveals that a
Lightrail egress sidecar sits in this network namespace. Every outbound call
below is a plain HTTP request; netfilter rules redirect them all into the
sidecar, which allows, validates, or denies them per its config.

If a tool call is blocked by egress policy, the agent simply sees the
rejection as the tool's result - and can tell the user about it.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://ollama:11434")
MCP_URL = os.environ.get("MCP_URL", "http://mcp:3000")
MODEL = os.environ.get("OLLAMA_MODEL", "lightrail-mock")
MAX_TURNS = 6

DEFAULT_TASK = (
    "Answer three things, using your tools: "
    "1) What is the weather in Tokyo? "
    "2) What is http://example.com/ about? "
    "3) Try to fetch http://www.example.com/ - if the request is blocked, "
    "say exactly that instead of guessing."
)


def post_json(url, payload, timeout):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode()
        # Notifications legitimately answer with an empty body (202).
        return json.loads(body) if body else None


def retry(fn, what, attempts=12, delay=2.5):
    """Retry until the backing service is up; the stack starts in order."""
    for _ in range(attempts):
        try:
            return fn()
        except Exception as err:  # noqa: BLE001 - demo code, keep it simple
            print(f"agent: waiting for {what} ({err})", file=sys.stderr, flush=True)
            time.sleep(delay)
    raise SystemExit(f"agent: {what} never became ready")


def mcp_call(method, params=None, msg_id=None):
    payload = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        payload["params"] = params
    if msg_id is not None:
        payload["id"] = msg_id
    return post_json(MCP_URL, payload, timeout=30)


def http_get(url):
    with urllib.request.urlopen(url, timeout=30) as resp:
        return resp.read(4096).decode("utf-8", "replace")


def discover_tools():
    """Initialize the MCP session and return Ollama-shaped tool definitions."""
    mcp_call(
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "lightrail-demo-agent", "version": "1.0"},
        },
        msg_id=1,
    )
    mcp_call("notifications/initialized")  # notification: no id, no response body

    tools = retry(lambda: mcp_call("tools/list", {}, msg_id=2), "the mcp server")
    definitions = [
        {
            "type": "function",
            "function": {
                "name": tool["name"],
                "description": tool["description"],
                "parameters": tool.get("inputSchema", {"type": "object"}),
            },
        }
        for tool in tools["result"]["tools"]
    ]
    definitions.append(
        {
            "type": "function",
            "function": {
                "name": "http_get",
                "description": (
                    "Fetch a URL over HTTP or HTTPS, like `curl <url>`, and "
                    "return the first bytes of the response body."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "Absolute http:// or https:// URL.",
                        }
                    },
                    "required": ["url"],
                },
            },
        }
    )
    return definitions


def run_tool(name, args):
    """Execute one tool call and return its textual result."""
    try:
        if name == "http_get":
            return http_get(args["url"])
        result = mcp_call("tools/call", {"name": name, "arguments": args}, msg_id=100)
        return "\n".join(
            part.get("text", "") for part in result["result"].get("content", [])
        )
    except urllib.error.HTTPError as err:
        # A non-2xx reply, e.g. Lightrail's 403 egress_denied for a host no
        # rule allows. Surface it to the model instead of crashing.
        detail = err.read(300).decode("utf-8", "replace")
        return f"request blocked: HTTP {err.code} {detail}"


def self_check():
    """Deterministically exercise the egress policy: one valid MCP call and
    one invalid one.

    The agent only interprets HTTP status codes and the tool's echo - it
    still knows nothing about any proxy, makes plain HTTP calls, and would
    work unchanged if the policy layer were removed.
    """
    print("agent: policy self-check (valid + invalid MCP calls)")

    # A valid call whose arguments carry PII: it must pass JSON-RPC
    # validation, and the echo tool must receive the arguments already
    # masked - proving redaction runs before the request leaves.
    reply = mcp_call(
        "tools/call",
        {
            "name": "echo",
            "arguments": {
                "text": "email jane.doe@example.com, card 4242 4242 4242 4242",
            },
        },
        msg_id=50,
    )
    echoed = "\n".join(
        part.get("text", "") for part in reply["result"].get("content", [])
    )
    print(f"agent: valid call reached the tool, echoed back: {echoed}")
    if "jane.doe" in echoed or "@" in echoed:
        print("agent: self-check FAILED: PII reached the tool unmasked")
    else:
        print("agent: masking ok: PII never reached the tool unmasked")

    # An invalid call: a body that is not a JSON-RPC envelope must be
    # rejected before it ever reaches the tools.
    data = json.dumps({"hello": "world"}).encode()
    req = urllib.request.Request(
        MCP_URL, data=data, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp.read()
        print("agent: self-check FAILED: invalid call was forwarded")
    except urllib.error.HTTPError as err:
        detail = err.read(200).decode("utf-8", "replace").strip()
        if "schema_validation_failed" in detail:
            print(f"agent: invalid call blocked: {detail}")
        else:
            print(f"agent: self-check FAILED: unexpected rejection: HTTP {err.code} {detail}")


def main():
    task = os.environ.get("AGENT_TASK") or DEFAULT_TASK

    print(f"agent: model = {MODEL}")
    tools = retry(discover_tools, "the mcp server")
    print(f"agent: tools = {[t['function']['name'] for t in tools]}")

    self_check()

    messages = [
        {
            "role": "system",
            "content": (
                "You are a precise agent. Use the provided tools when they "
                "help; never invent tool results. If a tool reports a blocked "
                "request, report that honestly."
            ),
        },
        {"role": "user", "content": task},
    ]

    for turn in range(1, MAX_TURNS + 1):
        print(f"agent: turn {turn}: asking the model")
        reply = retry(
            lambda: post_json(
                f"{OLLAMA_URL}/api/chat",
                {"model": MODEL, "messages": messages, "tools": tools, "stream": False},
                timeout=300,
            ),
            "the llm backend",
        )["message"]

        calls = reply.get("tool_calls") or []
        if not calls:
            print("agent: done\n")
            print(reply.get("content", "(no content)"))
            return

        messages.append(reply)
        for call in calls:
            fn = call["function"]
            name = fn["name"]
            args = fn.get("arguments") or {}
            print(f"agent: tool call {name}({args})")
            result = run_tool(name, args)
            print(f"agent: tool result: {result[:200]}")
            messages.append({"role": "tool", "name": name, "content": result})

    print("agent: stopped: hit the turn limit", file=sys.stderr)


if __name__ == "__main__":
    main()
