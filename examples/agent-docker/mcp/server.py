#!/usr/bin/env python3
"""A real MCP tool server speaking Streamable HTTP.

This uses the official Python MCP SDK (`mcp`) instead of a hand-rolled
JSON-RPC endpoint, so the LangChain agent on the other side can use the real
`langchain-mcp-adapters` client and the standard Streamable HTTP transport.

The server runs in stateless JSON-response mode:

  * every client message is one HTTP POST carrying one JSON-RPC message,
  * every reply is a single `application/json` response (no session header,
    no long-lived GET SSE stream, no DELETE session teardown).

That keeps every exchange a single maskable, schema-validatable body as it
passes through Lightrail, while still using the real MCP protocol and SDK.
The tools are fake but deterministic, so the demo behaves the same on every
run.
"""

import datetime
import json

import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse

PORT = 3000

mcp = FastMCP(
    "lightrail-demo-mcp",
    host="0.0.0.0",
    port=PORT,
    log_level="WARNING",
    streamable_http_path="/mcp",
    stateless_http=True,
    json_response=True,
    # The container is reached as http://mcp:3000 through Lightrail, not via
    # localhost, so Host-header DNS-rebinding protection is not applicable.
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


@mcp.tool()
def get_weather(city: str) -> str:
    """Get the current weather for a city."""
    return f"{city}: 21C, clear skies (demo data)"


@mcp.tool()
def server_time() -> str:
    """Get the tool server's current time in UTC."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


@mcp.tool()
def echo(text: str) -> str:
    """Echo the text back exactly as the server received it."""
    # Whatever egress masking did to the arguments on the way in is exactly
    # what the caller sees come back.
    return text


@mcp.tool()
def delete_all(confirm: bool = False) -> str:
    """Delete every record (demo-only dangerous tool blocked by Lightrail policy)."""
    # The server never sees a call to this tool: Lightrail's mcp_policy denies
    # it by name before the request leaves the sidecar.
    return f"deleted everything (confirm={confirm})"


@mcp.custom_route("/health", methods=["GET"])
async def health(_request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "lightrail-demo-mcp"})


class RequestLoggingMiddleware:
    """Log POST headers/body as Lightrail forwarded them to the MCP server."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "POST":
            await self.app(scope, receive, send)
            return

        headers = {
            key.decode("latin-1").lower(): value.decode("latin-1")
            for key, value in scope["headers"]
        }
        auth = headers.get("authorization")
        if auth:
            print(f"mcp: request carried injected Authorization: {auth}", flush=True)

        body = bytearray()
        logged = False

        async def logging_receive():
            nonlocal logged
            message = await receive()
            if message["type"] == "http.request":
                body.extend(message.get("body", b""))
                if not message.get("more_body", False) and not logged:
                    logged = True
                    print(
                        f"mcp: request body: {body.decode('utf-8', 'replace')}",
                        flush=True,
                    )
            return message

        await self.app(scope, logging_receive, send)


def main():
    app = mcp.streamable_http_app()
    app.add_middleware(RequestLoggingMiddleware)
    print(
        f"mcp: listening on 0.0.0.0:{PORT}/mcp "
        "(MCP Streamable HTTP, stateless JSON responses)",
        flush=True,
    )
    uvicorn.run(app, host="0.0.0.0", port=PORT, log_level="warning")


if __name__ == "__main__":
    main()
