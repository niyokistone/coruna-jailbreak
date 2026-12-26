#!/usr/bin/env python3
"""Local HTTP relay for an iPhone that reaches your hotspot but not your upstream.

Configure CORUNA_UPSTREAM with your own asset/API origin. The defaults are
reserved example values and will not contact any real server.
"""
from __future__ import annotations

import asyncio
import os
import sys

from aiohttp import ClientSession, ClientTimeout, web

UPSTREAM = os.environ.get("CORUNA_UPSTREAM", "http://upstream.invalid").rstrip("/")
BIND = os.environ.get("RELAY_BIND", "0.0.0.0")
PORT = int(os.environ.get("RELAY_PORT", "8080"))
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
    "accept-encoding",
}


async def proxy(request: web.Request) -> web.StreamResponse:
    client: ClientSession = request.app["client"]
    path = request.raw_path
    headers = {key: value for key, value in request.headers.items() if key.lower() not in HOP_BY_HOP}
    headers["Host"] = UPSTREAM.split("//", 1)[1]
    headers["Accept-Encoding"] = "identity"
    has_body = request.can_read_body
    body = await request.read() if has_body else None
    try:
        async with client.request(request.method, UPSTREAM + path, headers=headers, data=body, allow_redirects=False) as upstream:
            payload = await upstream.read()
            response_headers = {
                key: value for key, value in upstream.headers.items()
                if key.lower() not in {"connection", "keep-alive", "transfer-encoding", "upgrade", "content-encoding", "content-length"}
            }
            return web.Response(status=upstream.status, body=payload, headers=response_headers)
    except Exception as exc:  # relay diagnostics only
        sys.stderr.write(f"relay error {request.method} {path}: {exc!r}\n")
        sys.stderr.flush()
        return web.Response(status=502, text=f"relay upstream error: {exc}")


async def on_startup(app: web.Application) -> None:
    app["client"] = ClientSession(timeout=ClientTimeout(total=30, connect=8))


async def on_cleanup(app: web.Application) -> None:
    await app["client"].close()


async def main() -> None:
    app = web.Application(client_max_size=2 * 1024 * 1024)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    app.router.add_route("*", "/{tail:.*}", proxy)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, BIND, PORT)
    await site.start()
    print(f"relay listening on http://{BIND}:{PORT} -> {UPSTREAM}", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
