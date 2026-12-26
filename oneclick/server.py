#!/usr/bin/env python3
"""Coruna Jailbreak private one-click web console (localhost by default)."""
from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

from aiohttp import ClientSession, ClientTimeout, web

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from oneclick import __version__  # noqa: E402
from oneclick.config import Settings, parse_settings  # noqa: E402
from oneclick.engine import ApiError, Orchestrator  # noqa: E402

SERVICE_NAME = "coruna-oneclick"
CSP = (
    "default-src 'self'; connect-src 'self'; style-src 'self'; script-src 'self'; "
    "img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'none'"
)


def _security_headers(response: web.StreamResponse) -> None:
    if response.prepared:
        return
    response.headers["Cache-Control"] = "no-store, max-age=0"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Frame-Options"] = "DENY"


@web.middleware
async def _headers_middleware(request: web.Request, handler: Any) -> web.StreamResponse:
    response = await handler(request)
    _security_headers(response)
    return response


def _json(payload: Any, status: int = 200) -> web.Response:
    response = web.json_response(payload, status=status, dumps=lambda obj: json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
    _security_headers(response)
    return response


def _error(status: int, code: str, message: str) -> web.Response:
    return _json({"ok": False, "error": {"code": code, "message": message}}, status=status)


async def index(request: web.Request) -> web.StreamResponse:
    path = request.app["settings"].static_dir / "index.html"
    response = web.FileResponse(path)
    _security_headers(response)
    response.headers["Content-Type"] = "text/html; charset=utf-8"
    return response


async def static_asset(request: web.Request) -> web.StreamResponse:
    name = request.match_info.get("name", "")
    allowed = {"styles.css": "text/css; charset=utf-8", "app.js": "application/javascript; charset=utf-8"}
    if name not in allowed:
        return _error(404, "not_found", "asset not found")
    path = request.app["settings"].static_dir / name
    if not path.is_file():
        return _error(404, "not_found", "asset not found")
    response = web.FileResponse(path)
    _security_headers(response)
    response.headers["Content-Type"] = allowed[name]
    return response


async def favicon(request: web.Request) -> web.StreamResponse:
    return web.Response(status=204)


async def health(request: web.Request) -> web.Response:
    orch: Orchestrator = request.app["orch"]
    return _json({
        "ok": True, "service": SERVICE_NAME, "version": __version__,
        "mode": "mock" if orch.settings.mock else "real", "state": orch.status,
        "uptime_ms": int((time.monotonic() - orch._started_at) * 1000),
        "now": orch._now_iso(),
    })


async def state(request: web.Request) -> web.Response:
    orch: Orchestrator = request.app["orch"]
    return _json(orch.snapshot())


async def preflight(request: web.Request) -> web.Response:
    orch: Orchestrator = request.app["orch"]
    return _json({"ok": True, "preflight": orch.preflight, "state": orch.status})


async def run(request: web.Request) -> web.Response:
    orch: Orchestrator = request.app["orch"]
    try:
        payload = await request.json()
    except Exception:
        return _error(400, "invalid_json", "请求正文必须是 JSON 对象。")
    if not isinstance(payload, dict):
        return _error(400, "invalid_json", "请求正文必须是 JSON 对象。")
    try:
        result = await orch.start_run(payload.get("confirm"))
    except ApiError as exc:
        return _error(exc.status, exc.code, exc.message)
    return _json({"ok": True, **result}, status=202 if result.get("accepted") else 200)


async def events(request: web.Request) -> web.StreamResponse:
    orch: Orchestrator = request.app["orch"]
    response = web.StreamResponse(status=200, headers={
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no",
        "Content-Security-Policy": CSP,
        "X-Content-Type-Options": "nosniff",
    })
    await response.prepare(request)
    first = True
    last_seq = 0
    last_rev = -1
    try:
        while True:
            snap = orch.snapshot(events_after=None if first else last_seq)
            message = {"type": "state", "reset": first, "state": snap}
            data = json.dumps(message, ensure_ascii=False, separators=(",", ":"))
            await response.write(("data: " + data + "\n\n").encode("utf-8"))
            last_seq = snap["last_event_seq"]
            last_rev = snap["revision"]
            first = False
            changed = await orch.wait_for_revision(last_rev, timeout=10.0)
            if not changed:
                await response.write(b": ping\n\n")
    except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
        pass
    return response


async def _on_startup(app: web.Application) -> None:
    settings: Settings = app["settings"]
    orch: Orchestrator | None = app.get("orch")
    if orch is None:
        if settings.mock:
            orch = Orchestrator.build(settings)
        else:
            session = ClientSession(timeout=ClientTimeout(total=max(15.0, settings.upstream_timeout * 2)), trust_env=False)
            app["http_session"] = session
            orch = Orchestrator.build(settings, session)
        app["orch"] = orch
    app["owns_orchestrator"] = app.get("owns_orchestrator", True)
    await orch.start()


async def _on_cleanup(app: web.Application) -> None:
    orch: Orchestrator | None = app.get("orch")
    if orch is not None:
        await orch.shutdown()
    session = app.get("http_session")
    if session is not None and not session.closed:
        await session.close()


def create_app(settings: Settings | None = None, orchestrator: Orchestrator | None = None) -> web.Application:
    if settings is None and orchestrator is not None:
        settings = orchestrator.settings
    if settings is None:
        raise ValueError("settings or orchestrator is required")
    app = web.Application(middlewares=[_headers_middleware], client_max_size=64 * 1024)
    app["settings"] = settings
    if orchestrator is not None:
        app["orch"] = orchestrator
    app.on_startup.append(_on_startup)
    app.on_cleanup.append(_on_cleanup)
    app.router.add_get("/", index)
    app.router.add_get("/index.html", index)
    app.router.add_get("/static/{name}", static_asset)
    app.router.add_get("/favicon.ico", favicon)
    app.router.add_get("/api/health", health)
    app.router.add_get("/api/state", state)
    app.router.add_get("/api/preflight", preflight)
    app.router.add_get("/api/events", events)
    app.router.add_post("/api/run", run)
    return app


def main(argv: list[str] | None = None) -> int:
    settings = parse_settings(argv)
    app = create_app(settings=settings)
    print(
        f"Coruna Jailbreak one-click console: http://{settings.host}:{settings.port} "
        f"mode={'MOCK' if settings.mock else 'REAL'} state={settings.state_dir}",
        flush=True,
    )
    web.run_app(app, host=settings.host, port=settings.port, print=lambda *a, **k: None, handle_signals=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
