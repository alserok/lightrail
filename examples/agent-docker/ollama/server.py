#!/usr/bin/env python3
"""A deterministic stand-in for Ollama's /api/chat endpoint.

The demo agents speak the same Ollama wire protocol and cannot tell the
difference: they POST /api/chat with their tool definitions and follow the
tool_calls they get back. This mock replaces the real model, so the stack needs
no 2 GB model download and no CPU/GPU inference:

  * first chat turn: ask for the demo tool calls
    (get_weather Tokyo, http_get example.com twice, http_get www.example.com)
  * once tool results are in the conversation: summarise them and stop

Streaming requests (`"stream": true`, which is what LangChain/LangGraph's
ChatOllama sends) are answered as `application/x-ndjson` chunks exactly like
real Ollama: incremental token lines ending with a `"done": true` line. That
exercises Lightrail's streaming relay, while non-streaming requests keep the
single-JSON response used by the simple demo agent.

The duplicate example.com fetch exercises the Redis response cache: the first
response is stored by Lightrail for the rule's cache_ttl, the second is served
from Redis without dialing upstream again.

The /demo/* routes are deterministic policy-test endpoints used by the agent
self-checks (not by Ollama/LangChain): a structured response for response
schema + masking + cache, an intentionally invalid response, a rate-limited
endpoint, a compressed request/response exchange, and a paced NDJSON stream
whose PII is masked incrementally by Lightrail.

From Lightrail's point of view this is the same plain HTTP egress to the
`ollama` endpoint as with a real Ollama server - only deterministic and fast.
"""

import datetime
import gzip
import html
import json
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 11434
MOCK_MODEL = "lightrail-mock"

TOOL_CALLS = [
    {"function": {"name": "get_weather", "arguments": {"city": "Tokyo"}}},
    {"function": {"name": "http_get", "arguments": {"url": "http://example.com/"}}},
    {"function": {"name": "http_get", "arguments": {"url": "http://example.com/"}}},
    {"function": {"name": "http_get", "arguments": {"url": "http://www.example.com/"}}},
]


def now():
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


def chat_response(model, message, done=True, done_reason=None):
    obj = {"model": model, "created_at": now(), "message": message, "done": done}
    if done_reason is not None:
        obj["done_reason"] = done_reason
    return obj


def title_of(page):
    match = re.search(r"<title[^>]*>(.*?)</title>", page, re.IGNORECASE | re.DOTALL)
    if match:
        return html.unescape(match.group(1).strip())
    first_line = page.strip().splitlines()[0] if page.strip() else ""
    return first_line[:80] or "empty response"


def classify_tool_results(messages):
    """Extract the demo tool results regardless of completion order.

    LangGraph's ToolNode can execute the scripted calls concurrently, so the
    order of role=tool messages is not guaranteed. Classify by what each tool
    returned instead of relying on message position.
    """

    weather = None
    pages = []
    blocked = None
    for m in messages:
        if m.get("role") != "tool":
            continue
        content = str(m.get("content", ""))
        name = str(m.get("name") or m.get("tool_name") or "")
        if name == "get_weather" or "Tokyo:" in content:
            weather = content.strip()
        elif name == "http_get" and (
            "request blocked" in content or "egress_denied" in content
        ):
            blocked = content.strip()
        elif "request blocked" in content or "egress_denied" in content:
            blocked = content.strip()
        elif name == "http_get" or "Example Domain" in content:
            pages.append(content)
    return weather or "(weather unavailable)", pages, blocked or "(blocked call unavailable)"


def final_answer(messages):
    weather, pages, blocked = classify_tool_results(messages)
    if len(pages) >= 2:
        title = title_of(pages[0])
        example_line = (
            f'http://example.com/ fetched twice, both "{title}" '
            "(the repeat came from the Redis cache)"
        )
    elif len(pages) == 1:
        example_line = f'http://example.com/ is "{title_of(pages[0])}"'
    else:
        example_line = "http://example.com/ returned no result"
    return (
        f"Weather in Tokyo: {weather}. "
        f"{example_line}. "
        f"http://www.example.com/ was blocked as reported: {blocked}"
    )


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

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

    def _reply_gzip(self, status, obj):
        body = gzip.compress(json.dumps(obj).encode())
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _stream_masked_demo(self):
        """Paced NDJSON with PII for Lightrail's incremental stream masking."""
        lines = [
            {"line": i, "text": f"token {i} for jane.doe@example.com"}
            for i in range(1, 5)
        ]
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        for idx, obj in enumerate(lines):
            self.wfile.write((json.dumps(obj) + "\n").encode())
            self.wfile.flush()
            if idx + 1 < len(lines):
                time.sleep(0.25)

    def _stream_ndjson(self, model, pieces, tool_calls=None):
        """Write Ollama-style streaming NDJSON chunks and close the stream."""
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

        def write_chunk(message, done=False):
            obj = chat_response(model, message, done=done, done_reason="stop" if done else None)
            self.wfile.write((json.dumps(obj) + "\n").encode())
            self.wfile.flush()

        if tool_calls is not None:
            write_chunk({"role": "assistant", "content": "", "tool_calls": tool_calls})
        else:
            for idx, piece in enumerate(pieces):
                write_chunk({"role": "assistant", "content": piece})
                if idx + 1 < len(pieces):
                    # Small pacing makes it obvious to humans that tokens
                    # arrive incrementally while the stream is still open.
                    time.sleep(0.08)
        write_chunk({"role": "assistant", "content": ""}, done=True)

    def do_GET(self):
        if self.path == "/demo/structured":
            self._reply(
                200,
                {
                    "title": "structured demo",
                    "email": "jane.doe@example.com",
                    "items": [1, 2, 3],
                },
            )
            return
        if self.path == "/demo/bad-response":
            self._reply(200, {"unexpected": True})
            return
        if self.path == "/demo/rate-limited":
            self._reply(200, {"ok": True, "route": "rate-limited"})
            return
        if self.path == "/demo/stream-mask":
            self._stream_masked_demo()
            return
        if self.path == "/api/tags":
            self._reply(200, {"models": [{"name": MOCK_MODEL}]})
            return
        if self.path == "/api/version":
            self._reply(200, {"version": "0.0.0-lightrail-mock"})
            return
        if self.path == "/":
            self._reply(200, b"Ollama is running (lightrail mock)", "text/plain")
            return
        self._reply(404, {"error": "not found"})

    def do_POST(self):
        if self.path == "/demo/compressed":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                request = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                self._reply(400, {"error": "body must be JSON"})
                return
            # Lightrail decoded the gzip request and removed Content-Encoding
            # before forwarding; it will also decode this gzip response because
            # the rule validates response_schema.
            self._reply_gzip(
                200,
                {
                    "ok": True,
                    "received": request.get("message", ""),
                    "request_encoding": self.headers.get("Content-Encoding", "identity"),
                },
            )
            return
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
        stream = bool(request.get("stream", True))
        has_tool_results = any(m.get("role") == "tool" for m in messages)
        wants_tools = bool(request.get("tools"))

        # A plain chat (no tools offered, no tool results yet): used by the
        # LangChain demo to time NDJSON token streaming through Lightrail.
        if not has_tool_results and not wants_tools:
            greeting = (
                "Hello from the mock Ollama server. "
                "This answer is streamed as newline-delimited JSON."
            )
            if stream:
                print("ollama-mock: greeting (streaming NDJSON)", flush=True)
                self._stream_ndjson(model, [greeting[i : i + 24] for i in range(0, len(greeting), 24)])
            else:
                print("ollama-mock: greeting", flush=True)
                self._reply(200, chat_response(model, {"role": "assistant", "content": greeting}))
            return

        if stream:
            if has_tool_results:
                answer = final_answer(messages)
                print(f"ollama-mock: final answer (streaming): {answer}", flush=True)
                self._stream_ndjson(model, [answer[i : i + 24] for i in range(0, len(answer), 24)])
            else:
                print(
                    "ollama-mock: tool-call turn (streaming; get_weather, "
                    "http_get example.com x2, http_get www.example.com)",
                    flush=True,
                )
                self._stream_ndjson(model, [], tool_calls=TOOL_CALLS)
            return

        if has_tool_results:
            answer = final_answer(messages)
            print(f"ollama-mock: final answer: {answer}", flush=True)
            self._reply(
                200,
                chat_response(model, {"role": "assistant", "content": answer}),
            )
            return

        print(
            "ollama-mock: tool-call turn (get_weather, http_get example.com x2, "
            "http_get www.example.com)",
            flush=True,
        )
        self._reply(
            200,
            chat_response(
                model,
                {"role": "assistant", "content": "", "tool_calls": TOOL_CALLS},
            ),
        )

    def log_message(self, fmt, *args):
        print("ollama-mock: " + fmt % args, flush=True)


if __name__ == "__main__":
    print(f"ollama-mock: listening on 0.0.0.0:{PORT} (model {MOCK_MODEL})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
