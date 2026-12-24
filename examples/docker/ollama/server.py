#!/usr/bin/env python3
"""A deterministic stand-in for Ollama's /api/chat endpoint.

The demo agent speaks the same Ollama wire protocol and cannot tell the
difference: it POSTs /api/chat with its tool definitions and follows the
tool_calls it gets back. This mock replaces the real model, so the stack needs
no 2 GB model download and no CPU/GPU inference:

  * first chat turn: ask for the four demo tool calls
    (get_weather Tokyo, http_get example.com twice, http_get www.example.com)
  * once tool results are in the conversation: summarise them and stop

The duplicate example.com fetch exercises the Redis response cache: the first
response is stored by Lightrail for the rule's cache_ttl, the second is served
from Redis without dialing upstream again.

From Lightrail's point of view this is the same plain HTTP egress to the
`ollama` endpoint as with a real Ollama server - only deterministic and fast.
"""

import datetime
import html
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 11434
MOCK_MODEL = "lightrail-mock"

TOOL_CALLS = [
    {"function": {"name": "get_weather", "arguments": {"city": "Tokyo"}}},
    {"function": {"name": "http_get", "arguments": {"url": "http://example.com/"}}},
    {"function": {"name": "http_get", "arguments": {"url": "http://example.com/"}}},
    {"function": {"name": "http_get", "arguments": {"url": "http://www.example.com/"}}},
]


def chat_response(model, content="", tool_calls=None):
    message = {"role": "assistant", "content": content}
    if tool_calls:
        message["tool_calls"] = tool_calls
    return {
        "model": model,
        "created_at": datetime.datetime.now(datetime.timezone.utc)
        .isoformat()
        .replace("+00:00", "Z"),
        "message": message,
        "done": True,
        "done_reason": "stop",
    }


def title_of(page):
    match = re.search(r"<title[^>]*>(.*?)</title>", page, re.IGNORECASE | re.DOTALL)
    if match:
        return html.unescape(match.group(1).strip())
    first_line = page.strip().splitlines()[0] if page.strip() else ""
    return first_line[:80] or "empty response"


def final_answer(messages):
    # The agent runs the mock's tool calls in order and appends each result as
    # a role=tool message, so the last four results are exactly what we asked
    # for on the first turn: weather, example.com (cache miss), example.com
    # (cache hit), www.example.com (denied).
    results = [m.get("content", "") for m in messages if m.get("role") == "tool"]
    if len(results) < 4:
        return "The tool results are incomplete."
    weather, example_first, example_second, blocked = results[-4:]
    if title_of(example_first) == title_of(example_second):
        example_line = (
            f'http://example.com/ fetched twice, both "{title_of(example_first)}" '
            "(the repeat came from the Redis cache)"
        )
    else:
        example_line = "the two http://example.com/ fetches returned different content"
    return (
        f"Weather in Tokyo: {weather}. "
        f"{example_line}. "
        f"http://www.example.com/ was blocked as reported: {blocked.strip()}"
    )


class Handler(BaseHTTPRequestHandler):
    def _reply(self, status, obj, content_type="application/json"):
        if isinstance(obj, bytes):
            body = obj
        else:
            body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/tags":
            self._reply(200, {"models": [{"name": MOCK_MODEL}]})
            return
        if self.path == "/":
            self._reply(200, b"Ollama is running (lightrail mock)", "text/plain")
            return
        self._reply(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/api/chat":
            self._reply(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            request = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._reply(400, {"error": "body must be JSON"})
            return

        model = request.get("model", MOCK_MODEL)
        messages = request.get("messages", [])
        if any(m.get("role") == "tool" for m in messages):
            answer = final_answer(messages)
            print(f"ollama-mock: final answer: {answer}", flush=True)
            self._reply(200, chat_response(model, content=answer))
            return

        print(
            "ollama-mock: tool-call turn (get_weather, http_get example.com x2, "
            "http_get www.example.com)",
            flush=True,
        )
        self._reply(200, chat_response(model, tool_calls=TOOL_CALLS))

    def log_message(self, fmt, *args):
        print("ollama-mock: " + fmt % args, flush=True)


if __name__ == "__main__":
    print(f"ollama-mock: listening on 0.0.0.0:{PORT} (model {MOCK_MODEL})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
