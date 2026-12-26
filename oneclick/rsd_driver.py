#!/usr/bin/env python3
"""Private RSD-only Safari trigger for the Coruna one-click console.

Derived from the verified evidence/l5e-trigger/phone_ops.py cold sequence.
It never executes the exploit itself: it only wakes/unlocks the test iPhone,
opens the local Coruna URL in Safari, and keeps the screen active until the
parent observes native handoff.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from pymobiledevice3.remote import userspace_tunnel
from pymobiledevice3.remote.core_device.app_service import AppServiceService
from pymobiledevice3.remote.core_device.hid_service import (
    DIGITIZER_EDGE_NONE,
    IndigoHIDService,
)
from pymobiledevice3.remote.core_device.pasteboard_service import (
    PasteboardService,
    text_item,
)

T0 = time.perf_counter()


def emit(kind: str, **fields: Any) -> None:
    record = {
        "wall": datetime.now().isoformat(timespec="milliseconds"),
        "rel_ms": round((time.perf_counter() - T0) * 1000, 1),
        "kind": kind,
        **fields,
    }
    print(json.dumps(record, ensure_ascii=False), flush=True)


def safe_error(exc: BaseException) -> str:
    text = f"{type(exc).__name__}: {exc}"
    text = " ".join(text.split())
    return text[:280]


async def press_button(hid: IndigoHIDService, usage_page: int, usage_code: int,
                       hold: float = 0.05) -> None:
    await hid.send_button(usage_page, usage_code, 1)
    await asyncio.sleep(hold)
    await hid.send_button(usage_page, usage_code, 2)


async def run(args: argparse.Namespace) -> int:
    stop_file = Path(args.stop_file) if args.stop_file else None
    deadline = time.monotonic() + args.max_seconds
    host, port_text = args.rsd.rsplit(":", 1)
    if not host or not port_text.isdigit():
        emit("fatal", error="invalid_rsd_address")
        return 2
    emit("connecting")
    rsd = None
    try:
        rsd = await asyncio.wait_for(
            userspace_tunnel.establish_userspace_rsd(
                remotepairing=True, remotepairing_address=(host, int(port_text))
            ),
            timeout=25.0,
        )
        emit("connected")
        async with IndigoHIDService(rsd) as hid:
            # Reset to a known lock-screen starting point. The verified test
            # device has no passcode; a secured device will stop at the lock
            # screen and time out without touching the kernel.
            emit("locking")
            await press_button(hid, 12, 48, 0.05)
            await asyncio.sleep(0.95)

            emit("waking")
            await press_button(hid, 12, 64, 0.05)
            await asyncio.sleep(0.4)

            emit("unlocking")
            await hid.drag(0.5, 0.97, 0.5, 0.30, 30, 0.35, DIGITIZER_EDGE_NONE)
            await asyncio.sleep(0.35)

            emit("launching_safari")
            async with AppServiceService(rsd) as app:
                await app.launch_application("com.apple.mobilesafari", [], True, False, {})
            await asyncio.sleep(1.35)
            if stop_file and stop_file.exists():
                emit("stopped", reason="stop_file")
                return 0

            emit("focusing_address")
            await hid.tap(0.500, 0.885, 0.05)
            await asyncio.sleep(0.8)

            emit("copying_url")
            async with PasteboardService(rsd) as pasteboard:
                await pasteboard.set([text_item(args.url)], "general")
            await asyncio.sleep(0.45)

            emit("choosing_suggestion")
            await hid.tap(0.297, 0.640, 0.05)
            await asyncio.sleep(0.8)

            emit("navigating")
            await hid.tap(0.889, 0.884, 0.05)
            await asyncio.sleep(0.9)
            emit("navigated")

            last_keepalive = time.monotonic()
            seq = 0
            while True:
                if stop_file is not None and stop_file.exists():
                    emit("stopped", reason="stop_file", keepalives=seq)
                    break
                now = time.monotonic()
                if now >= deadline:
                    emit("fatal", error="driver_max_seconds_reached", keepalives=seq)
                    return 2
                if args.keepalive_interval > 0 and now - last_keepalive >= args.keepalive_interval:
                    # A very short touch at the right bezel keeps the display
                    # alive without pressing the page's primary control.
                    await hid.tap(args.keepalive_x, args.keepalive_y, 0.01)
                    seq += 1
                    last_keepalive = time.monotonic()
                    emit("keepalive", seq=seq)
                await asyncio.sleep(0.2)
        emit("closed")
        return 0
    except asyncio.TimeoutError:
        emit("fatal", error="rsd_connect_timeout")
        return 2
    except asyncio.CancelledError:
        emit("stopped", reason="cancelled")
        return 0
    except Exception as exc:
        emit("fatal", error=safe_error(exc))
        return 2
    finally:
        close = getattr(rsd, "close", None)
        if close is not None:
            try:
                await close()
            except Exception:
                pass


def main() -> int:
    logging.disable(logging.CRITICAL)
    parser = argparse.ArgumentParser(description="Coruna one-click RSD Safari trigger")
    parser.add_argument("--rsd", required=True, help="private RemotePairing HOST:PORT")
    parser.add_argument("--url", required=True, help="device-reachable local relay URL")
    parser.add_argument("--stop-file", default="")
    parser.add_argument("--run-id", default="")
    parser.add_argument("--max-seconds", type=float, default=180.0)
    parser.add_argument("--keepalive-interval", type=float, default=6.0)
    parser.add_argument("--keepalive-x", type=float, default=0.985)
    parser.add_argument("--keepalive-y", type=float, default=0.50)
    args = parser.parse_args()
    try:
        return asyncio.run(run(args))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
