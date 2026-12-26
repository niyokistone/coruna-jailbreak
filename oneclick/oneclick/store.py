from __future__ import annotations

import json
import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def iso_epoch(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def atomic_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{threading_id()}.tmp")
    temp.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp, path)


def threading_id() -> int:
    import threading
    return threading.get_ident()


def append_jsonl(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")


class RunStore:
    """Durable local evidence: raw snapshots, deduplicated probes and events."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self.runs_dir = state_dir / "runs"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.runs_dir.mkdir(parents=True, exist_ok=True)

    def new_run_id(self) -> str:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        return f"oc-{stamp}-{uuid.uuid4().hex[:6]}"

    def run_dir(self, run_id: str) -> Path:
        safe = "".join(ch for ch in run_id if ch.isalnum() or ch in "-_")
        return self.runs_dir / safe

    def create_run(self, run: dict[str, Any]) -> Path:
        directory = self.run_dir(run["id"])
        directory.mkdir(parents=True, exist_ok=True)
        self.save_run(run)
        return directory

    def save_run(self, run: dict[str, Any], force: bool = True) -> None:
        atomic_json(self.run_dir(run["id"]) / "run.json", run)
        if run.get("status") != "running":
            atomic_json(self.state_dir / "current.json", run)

    def append_event(self, run_id: str, event: dict[str, Any]) -> None:
        append_jsonl(self.run_dir(run_id) / "events.jsonl", event)

    def append_probe(self, run_id: str, entry: dict[str, Any]) -> None:
        append_jsonl(self.run_dir(run_id) / "probes.jsonl", entry)

    def append_snapshot(self, run_id: str, snapshot: dict[str, Any]) -> None:
        append_jsonl(self.run_dir(run_id) / "snapshots.jsonl", snapshot)

    def append_background_probe(self, entry: dict[str, Any]) -> None:
        append_jsonl(self.state_dir / "background-probes.jsonl", entry)

    def load_seen(self) -> list[str]:
        path = self.state_dir / "seen.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return [str(x) for x in data][-1200:]
        except (OSError, ValueError):
            pass
        return []

    def save_seen(self, fingerprints: list[str]) -> None:
        atomic_json(self.state_dir / "seen.json", fingerprints[-1200:])

    def load_latest_run(self) -> dict[str, Any] | None:
        for path in sorted(self.runs_dir.glob("*/run.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("id"), str):
                    return data
            except (OSError, ValueError):
                continue
        return None

    def run_log_path(self, run_id: str, name: str) -> Path:
        return self.run_dir(run_id) / name


def wall_clock_ms() -> int:
    return int(time.time() * 1000)
