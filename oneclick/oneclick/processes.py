from __future__ import annotations

import asyncio
import json
import os
import re
from pathlib import Path
from typing import Any


class ProcessProviderError(RuntimeError):
    pass


def _name_of(item: Any) -> str:
    if isinstance(item, str):
        return item
    if not isinstance(item, dict):
        return ""
    for key in ("ProcessName", "processName", "name", "Name", "executable", "path"):
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _pid_of(key: Any, item: Any) -> int | None:
    candidates: list[Any] = []
    if isinstance(item, dict):
        for k in ("pid", "PID", "processIdentifier", "ProcessIdentifier"):
            if k in item:
                candidates.append(item[k])
    candidates.append(key)
    for value in candidates:
        try:
            pid = int(value)
            if pid >= 0:
                return pid
        except (TypeError, ValueError):
            continue
    return None


def parse_processes(payload: Any) -> list[dict[str, Any]]:
    """Normalize pymobiledevice3 ps/list-processes JSON shapes."""
    if isinstance(payload, str):
        payload = json.loads(payload)
    if isinstance(payload, dict) and "Payload" in payload:
        payload = payload["Payload"]
    rows: list[tuple[Any, Any]] = []
    if isinstance(payload, dict):
        rows = list(payload.items())
    elif isinstance(payload, list):
        rows = [(None, item) for item in payload]
    else:
        raise ValueError("unexpected process list shape")
    result: list[dict[str, Any]] = []
    for key, item in rows:
        if isinstance(item, dict) and isinstance(item.get("Payload"), (dict, list)):
            result.extend(parse_processes(item["Payload"]))
            continue
        name = _name_of(item)
        pid = _pid_of(key, item)
        if not name and isinstance(item, dict) and isinstance(item.get("pid"), dict):
            name = _name_of(item["pid"])
        if not name:
            continue
        result.append({"pid": pid, "name": name})
    return result


def extract_json_document(text: str) -> Any:
    """The wrapper/CLI can print warnings before JSON. Decode the JSON value."""
    clean = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", text or "").strip()
    if not clean:
        raise ValueError("empty process list output")
    try:
        return json.loads(clean)
    except ValueError:
        pass
    decoder = json.JSONDecoder()
    for start, char in enumerate(clean):
        if char not in "[{":
            continue
        try:
            value, end = decoder.raw_decode(clean[start:])
        except ValueError:
            continue
        if isinstance(value, (dict, list)) and not clean[start + end:].strip(" \r\n\t."):
            return value
    raise ValueError("no complete JSON process document found")


def detect_jailbroken(processes: list[dict[str, Any]]) -> dict[str, Any]:
    jbd: list[int] = []
    sileo: list[int] = []
    for proc in processes:
        name = str(proc.get("name") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
        pid = proc.get("pid") if isinstance(proc.get("pid"), int) else None
        if name == "jailbreakd":
            jbd.append(pid if pid is not None else -1)
        elif name == "sileo":
            sileo.append(pid if pid is not None else -1)
    jbd_pid = min(jbd) if jbd else None
    sileo_pid = min(sileo) if sileo else None
    return {
        "jailbroken": jbd_pid is not None,
        "jailbreakd_pid": jbd_pid,
        "sileo_pid": sileo_pid,
        # jbd is the required signal; Sileo strengthens the evidence when present.
        "criterion": ("jailbreakd+sileo" if jbd_pid is not None and sileo_pid is not None
                      else "jailbreakd" if jbd_pid is not None
                      else "sileo_only" if sileo_pid is not None else "none"),
    }


def parse_rsd_addr(raw: str) -> tuple[str, int]:
    if not raw or raw.count(":") != 1:
        raise ProcessProviderError("ONECLICK_RSD_ADDR must be HOST:PORT")
    host, port_text = raw.rsplit(":", 1)
    host = host.strip()
    if not host or not port_text.isdigit() or not (0 < int(port_text) < 65536):
        raise ProcessProviderError("ONECLICK_RSD_ADDR must be HOST:PORT")
    return host, int(port_text)


def build_process_command(settings: Any) -> list[str]:
    host, port = parse_rsd_addr(settings.rsd_addr)
    if not settings.pymd_wrapper or not Path(settings.pymd_wrapper).is_file():
        raise ProcessProviderError("pymobiledevice3 wrapper is missing")
    return [
        settings.python_exe, "-W", "ignore", str(settings.pymd_wrapper),
        "--no-color", "processes", "ps", "--rsd", host, str(port),
    ]


class RealProcessProvider:
    """Read-only `pymobiledevice3 processes ps` through the verified wrapper."""

    def __init__(self, settings: Any, timeout: float = 12.0) -> None:
        self.settings = settings
        self.timeout = timeout

    async def fetch_processes(self) -> list[dict[str, Any]]:
        cmd = build_process_command(self.settings)
        env = os.environ.copy()
        env["PYTHONWARNINGS"] = "ignore"
        env["PYTHONIOENCODING"] = "utf-8"
        env["NO_COLOR"] = "1"
        creationflags = 0x08000000 if os.name == "nt" else 0
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                env=env, creationflags=creationflags,
            )
        except OSError as exc:
            raise ProcessProviderError(f"cannot launch process probe: {exc}") from exc
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=self.timeout)
        except asyncio.TimeoutError as exc:
            proc.kill()
            await proc.communicate()
            raise ProcessProviderError("device process probe timed out") from exc
        if proc.returncode != 0:
            tail = stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or ["no stderr"]
            raise ProcessProviderError(f"pymobiledevice3 exited {proc.returncode}: {tail[0][:180]}")
        try:
            text = stdout.decode("utf-8", "replace")
            payload = extract_json_document(text)
            return parse_processes(payload)
        except (ValueError, json.JSONDecodeError) as exc:
            raise ProcessProviderError(f"unexpected process probe output: {exc}") from exc
