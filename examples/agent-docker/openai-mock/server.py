#!/usr/bin/env python3
"""An OpenAI-compatible mock /v1/chat/completions endpoint, served over TLS.

It speaks the OpenAI wire protocol well enough for the real `openai` Python SDK
(which is what LangChain's ChatOpenAI uses) to talk to it unchanged:

  * first turn: stream five scripted tool calls as OpenAI SSE chunks
    (get_weather Tokyo, echo with PII, http_get example.com twice, and
    http_get www.example.com which policy blocks)
  * after the tool results come back: stream a final summarising answer

Responses use `text/event-stream` with HTTP chunked transfer encoding, exactly
like the real API, and pause between content chunks so a caller can observe
whether tokens arrive incrementally or all at once.

The TLS certificate is signed by the demo CA for `api.openai.com` (or
`openai-mock` on Kubernetes). When the demo CA is mounted at `/certs/ca.crt`,
the server also requires a client certificate signed by that CA, so Lightrail's
upstream TLS verification and mTLS (`upstream_tls.client_cert/client_key`) are
exercised end to end. Lightrail's MITM rule terminates the agent's TLS with a
leaf minted by the demo CA (trusted by the agent via SSL_CERT_FILE), validates
and augments the plaintext HTTP request, then re-encrypts to this server with
SNI matching the rule host. Logs show the Authorization header actually
received.
"""

import html
import json
import os
import re
import ssl
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "443"))
CERT_FILE = "/certs/server.crt"
KEY_FILE = "/certs/server.key"
MOCK_MODEL = "lightrail-openai-mock"

TOOL_CALLS = [
    {"name": "get_weather", "arguments": {"city": "Tokyo"}},
    {
        "name": "echo",
        "arguments": {
            "text": "email jane.doe@example.com, card 4111 1111 1111 1111"
        },
    },
    {"name": "http_get", "arguments": {"url": "http://example.com/"}},
    {"name": "http_get", "arguments": {"url": "http://example.com/"}},
    {"name": "http_get", "arguments": {"url": "http://www.example.com/"}},
]


def title_of(page):
    match = re.search(r"<title[^>]*>(.*?)</title>", page, re.IGNORECASE | re.DOTALL)
    if match:
        return html.unescape(match.group(1).strip())
    first_line = page.strip().splitlines()[0] if page.strip() else ""
    return first_line[:80] or "empty response"


def classify_tool_results(messages):
    weather, echo, blocked = None, None, None
    pages = []
    for m in messages:
        if m.get("role") != "tool":
            continue
        content = str(m.get("content", ""))
        if "Tokyo:" in content:
            weather = content.strip()
        elif "request blocked" in content or "egress_denied" in content:
            blocked = content.strip()
        elif "Example Domain" in content or "example.com" in title_of(content).lower():
            pages.append(content)
        else:
            echo = content.strip()
    return (
        weather or "(weather unavailable)",
        echo or "(echo unavailable)",
        pages,
        blocked or "(blocked call unavailable)",
    )


def final_answer(messages):
    weather, echo, pages, blocked = classify_tool_results(messages)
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
        f"The echo tool came back masked: {echo}. "
        f"{example_line}. "
        f"http://www.example.com/ was blocked as reported: {blocked}"
    )


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Reap idle keep-alive connections, and treat a peer closing a pooled
    # connection as a normal disconnect instead of printing a traceback.
    timeout = 60

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, ssl.SSLError):
            self.close_connection = True

    # --- framing helpers -------------------------------------------------

    def _write_json(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _write_chunk(self, data):
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def _start_sse(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def _sse_event(self, payload):
        if isinstance(payload, str):
            data = payload
        else:
            data = json.dumps(payload)
        self._write_chunk(("data: " + data + "\n\n").encode())

    def _end_sse(self):
        self._sse_event("[DONE]")
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def _chunk(self, delta, finish_reason=None, model=MOCK_MODEL):
        return {
            "id": "chatcmpl-lightrail-demo",
            "object": "chat.completion.chunk",
            "created": int(time.time()),
            "model": model,
            "choices": [
                {"index": 0, "delta": delta, "finish_reason": finish_reason}
            ],
        }

    def _stream_tool_calls(self, model):
        self._sse_event(self._chunk({"role": "assistant", "content": ""}, model=model))
        for index, call in enumerate(TOOL_CALLS):
            args = json.dumps(call["arguments"])
            call_id = f"call_{index + 1:02d}_{uuid.uuid4().hex[:8]}"
            self._sse_event(
                self._chunk(
                    {
                        "tool_calls": [
                            {
                                "index": index,
                                "id": call_id,
                                "type": "function",
                                "function": {"name": call["name"], "arguments": ""},
                            }
                        ]
                    },
                    model=model,
                )
            )
            # Split the JSON arguments across two deltas, like real providers
            # stream partial function arguments.
            mid = len(args) // 2
            for part in (args[:mid], args[mid:]):
                self._sse_event(
                    self._chunk(
                        {
                            "tool_calls": [
                                {"index": index, "function": {"arguments": part}}
                            ]
                        },
                        model=model,
                    )
                )
                time.sleep(0.04)
        self._sse_event(self._chunk({}, "tool_calls", model=model))
        self._end_sse()

    def _stream_answer(self, model, answer):
        self._sse_event(self._chunk({"role": "assistant", "content": ""}, model=model))
        pieces = [answer[i : i + 16] for i in range(0, len(answer), 16)]
        for index, piece in enumerate(pieces):
            self._sse_event(self._chunk({"content": piece}, model=model))
            if index + 1 < len(pieces):
                # Deliberate pacing: tokens arrive over ~1.5-3 seconds while
                # the response is still open. A buffering proxy would show the
                # first chunk only after the whole delay.
                time.sleep(0.15)
        self._sse_event(self._chunk({}, "stop", model=model))
        self._end_sse()

    def _json_completion(self, model, message, finish_reason):
        return {
            "id": "chatcmpl-lightrail-demo",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": message,
                    "finish_reason": finish_reason,
                }
            ],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }

    # --- routes ----------------------------------------------------------

    def do_GET(self):
        if self.path == "/v1/models":
            self._write_json(
                200,
                {"object": "list", "data": [{"id": MOCK_MODEL, "object": "model"}]},
            )
            return
        if self.path == "/":
            self._write_json(200, {"status": "ok", "model": MOCK_MODEL})
            return
        self._write_json(404, {"error": {"message": "not found"}})

    def do_POST(self):
        if self.path != "/v1/chat/completions":
            self._write_json(404, {"error": {"message": "not found"}})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            request = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._write_json(400, {"error": {"message": "body must be JSON"}})
            return

        model = request.get("model", MOCK_MODEL)
        messages = request.get("messages", [])
        stream = bool(request.get("stream", False))
        auth = self.headers.get("Authorization", "(missing)")
        print(
            f"openai-mock: POST /v1/chat/completions model={model} "
            f"stream={stream} messages={len(messages)} "
            f"tools={len(request.get('tools') or [])} "
            f"Authorization={auth!r}",
            flush=True,
        )

        has_tool_results = any(m.get("role") == "tool" for m in messages)
        if has_tool_results:
            answer = final_answer(messages)
            print(f"openai-mock: final answer: {answer}", flush=True)
            if stream:
                self._start_sse()
                self._stream_answer(model, answer)
            else:
                self._write_json(
                    200,
                    self._json_completion(
                        model, {"role": "assistant", "content": answer}, "stop"
                    ),
                )
            return

        print(
            "openai-mock: tool-call turn (get_weather, echo, "
            "http_get example.com x2, http_get www.example.com)",
            flush=True,
        )
        if stream:
            self._start_sse()
            self._stream_tool_calls(model)
        else:
            tool_calls = [
                {
                    "id": f"call_{index + 1:02d}_{uuid.uuid4().hex[:8]}",
                    "type": "function",
                    "function": {
                        "name": call["name"],
                        "arguments": json.dumps(call["arguments"]),
                    },
                }
                for index, call in enumerate(TOOL_CALLS)
            ]
            self._write_json(
                200,
                self._json_completion(
                    model,
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": tool_calls,
                    },
                    "tool_calls",
                ),
            )

    def log_message(self, fmt, *args):
        print("openai-mock: " + fmt % args, flush=True)


def main():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT_FILE, KEY_FILE)
    # The demo CA is mounted next to the server certificate. When present the
    # mock requires a client certificate signed by that CA, so Lightrail's
    # upstream_tls client_cert/client_key (mTLS) is exercised end to end.
    ca_file = "/certs/ca.crt"
    if os.path.exists(ca_file):
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=ca_file)
        print("openai-mock: mTLS client certificates required", flush=True)
    ctx.set_alpn_protocols(["http/1.1"])
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(
        f"openai-mock: listening on https://0.0.0.0:{PORT} (model {MOCK_MODEL})",
        flush=True,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
