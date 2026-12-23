#!/usr/bin/env python3
"""A minimal MCP-style tool server speaking JSON-RPC over plain HTTP POSTs.

This is deliberately not a full MCP implementation: it answers the subset the
demo agent needs (initialize, tools/list, tools/call). The tools are fake but
deterministic, so the demo behaves the same on every run.
"""

import datetime
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOOLS = [
    {
        "name": "get_weather",
        "description": "Get the current weather for a city.",
        "inputSchema": {
            "type": "object",
            "properties": {"city": {"type": "string"}},
            "required": ["city"],
        },
    },
    {
        "name": "server_time",
        "description": "Get the tool server's current time in UTC.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def call_tool(name, args):
    if name == "get_weather":
        city = args.get("city", "nowhere")
        return f"{city}: 21C, clear skies (demo data)"
    if name == "server_time":
        return datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
    raise KeyError(name)


class Handler(BaseHTTPRequestHandler):
    def _reply(self, status, obj):
        body = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        # Handy for smoke tests: shows the server is up and lists its tools.
        self._reply(
            200,
            {"service": "lightrail-demo-mcp", "tools": [t["name"] for t in TOOLS]},
        )

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            msg = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._reply(400, {"error": "body must be JSON"})
            return

        if "id" not in msg:
            # A notification: acknowledge it, send nothing back.
            self._reply(202, None)
            return

        try:
            result = self._dispatch(msg.get("method", ""), msg)
        except KeyError as err:
            self._reply(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "error": {"code": -32601, "message": f"no such method or tool: {err}"},
                },
            )
            return

        self._reply(200, {"jsonrpc": "2.0", "id": msg["id"], "result": result})

    def _dispatch(self, method, msg):
        if method == "initialize":
            return {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "lightrail-demo-mcp", "version": "1.0"},
            }
        if method == "tools/list":
            return {"tools": TOOLS}
        if method == "tools/call":
            params = msg.get("params", {})
            text = call_tool(params["name"], params.get("arguments", {}))
            return {"content": [{"type": "text", "text": text}], "isError": False}
        raise KeyError(method)

    def log_message(self, fmt, *args):
        print("mcp: " + fmt % args, flush=True)


if __name__ == "__main__":
    print("mcp: listening on 0.0.0.0:3000", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 3000), Handler).serve_forever()
