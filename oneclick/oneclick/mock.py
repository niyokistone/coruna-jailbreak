from __future__ import annotations

import asyncio
import struct
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable


def _chunks_for_text(text: str, base_code: int, *, limit_chunks: int = 11) -> list[tuple[int, int, int, int]]:
    raw = text.encode("ascii", "replace")
    if len(raw) % 24 == 0:
        raw += b" "
    out: list[tuple[int, int, int, int]] = []
    for idx in range(min(limit_chunks, (len(raw) + 23) // 24)):
        chunk = raw[idx * 24:(idx + 1) * 24].ljust(24, b"\x00")
        w0, w1, w2 = struct.unpack("<QQQ", chunk)
        out.append((base_code + idx, w0, w1, w2))
    return out


class MockScenario:
    """Deterministic, explicitly-labelled simulation of the verified E+B run.

    Probe payloads mirror the shapes recorded from the real device. They are
    used only when ONECLICK_MOCK=1 or in unit tests. The provider exposes a
    100-entry ring, so later noise truly evicts early structured probes.
    """

    def __init__(self, speed: float = 1.0, *, initial_jailbroken: bool = False,
                 fail_engine: bool = False) -> None:
        self.speed = max(0.0001, float(speed))
        self.initial_jailbroken = initial_jailbroken
        self.fail_engine = fail_engine
        self.started_mono: float | None = None
        self.started_wall: datetime | None = None
        self.session_id = uuid.uuid4().hex
        self.driver_starts = 0
        self.early_stops = 0
        self.trigger_count = 0
        self._events: list[tuple[float, dict[str, Any]]] = []
        self._cursor = 0
        self._ring: list[dict[str, Any]] = []
        self._session_schedule: list[tuple[float, dict[str, Any]]] = []
        self._session_events: list[dict[str, Any]] = []
        self._last_session_ts: str | None = None

    def trigger(self) -> None:
        if self.started_mono is not None:
            return
        self.driver_starts += 1
        self.trigger_count += 1
        self.started_mono = asyncio.get_running_loop().time()
        self.started_wall = datetime.now(timezone.utc)
        self._build_probe_schedule()
        self._build_session_schedule()

    @property
    def progress(self) -> float:
        if self.started_mono is None:
            return -1.0
        return (asyncio.get_running_loop().time() - self.started_mono) / self.speed

    def _wall(self, base_t: float) -> str:
        assert self.started_wall is not None
        moment = self.started_wall + timedelta(seconds=base_t)
        return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    def _build_probe_schedule(self) -> None:
        events: list[tuple[float, dict[str, Any]]] = []

        def add(t: float, code: int, *, ft: int = 0, dec: int = 0, arena: int = 0,
                pid: int = 434, uid: int = 0) -> None:
            events.append((t, {
                "received_at": self._wall(t),
                "remote": "mock-ring",
                "data": {
                    "probe": "relaxin-loader-raw", "stage": "L1", "code": code,
                    "choma_ft": ft, "xpf_dec": dec, "arena": arena, "pid": pid, "uid": uid,
                },
            }))

        def add_log(t: float, text: str, *, pid: int = 434, uid: int = 0) -> None:
            for code, w0, w1, w2 in _chunks_for_text(text, 2000):
                add(t, code, ft=w0, dec=w1, arena=w2, pid=pid, uid=uid)

        def update(t: float, position: int, stage: int, status: int = 0) -> None:
            ft = (position << 32) | 12
            dec = (stage << 32) | status
            add(t, 901, ft=ft, dec=dec, arena=0x50000000 + position, pid=434, uid=0)

        # Browser-owned phases are emitted by MockSessionProvider. The native
        # outer only reports after Stage 3 hands off.
        add(3.60, 0, ft=1, dec=10744293312, arena=10752375424, pid=434, uid=501)
        add(3.72, 900, pid=434, uid=0)
        update(3.85, 4, 3)
        add_log(4.08, "primitive availability phase=kernel_access_commit engine_access=true")
        update(4.55, 5, 4)
        add_log(4.70, "privilege escalation begin pid=434 uid=501 euid=501 gid=501 egid=501")
        # Values from the verified candidate C/E evidence share the same field layout.
        add(4.82, 3150, ft=18446743932059116184, dec=18446743924249514464,
            arena=18446743931982393328, pid=434, uid=501)
        add(4.94, 3151, ft=0, dec=0, arena=18446743924251157328, pid=434, uid=0)
        add(5.06, 3152, ft=27, dec=0, arena=0, pid=434, uid=0)
        add_log(5.20, "privilege escalation complete bootstrap_identity_active=true uid=0 euid=0 gid=0 egid=0 /var_access=true")
        add_log(5.27, "[5/12] privilege escalation")
        add_log(5.45, "Extracting Bootstrap")
        add_log(5.88, "bootstrap preparation complete")
        add_log(5.96, "[6/12] bootstrap preparation")
        update(6.05, 6, 5)
        update(6.75, 7, 6)
        add_log(6.88, "located BaseBin path=/var/containers/Bundle/Application/.jbroot-0123456789ABCDEF/basebin")
        add_log(7.00, "randomizing BaseBin CDHashes and bootstrapping trust")
        add_log(8.60, "BaseBin CDHashes randomized and trust cache published")
        add_log(8.70, "BaseBin trust cache verified for jbctl, opainject, and launchdhook")
        add_log(8.80, "[7/12] BaseBin trust")
        update(8.40, 8, 7)
        add_log(9.00, "stashing boomerang server port in launchd")
        add_log(9.15, "injecting launchdhook into PID 1")
        add_log(9.45, "launchd primitive handoff completed")
        add_log(9.55, "[8/12] launchd handoff")
        update(9.70, 9, 8)
        add_log(9.85, "waiting for jailbreakd check-in")
        add_log(10.15, "jailbreakd check-in completed attempt=1")
        add_log(10.25, "[9/12] jailbreakd check-in")
        add(10.40, 900, ft=1, dec=1, arena=0, pid=434, uid=0)
        update(10.50, 10, 10)
        add_log(10.75, "SystemHook payload ready path=/var/containers/Bundle/Application/.jbroot-0123456789ABCDEF/basebin/systemhook.dylib")
        add_log(10.95, "[10/12] SystemHook activation")
        update(11.15, 11, 11)
        add_log(11.30, "bootstrap finalization completed")
        add_log(11.45, "[11/12] bootstrap finalization")
        add_log(11.65, "phase=ioregistry_snapshot stage=complete status=0")
        update(11.85, 12, 12)
        add_log(11.95, "phase=reboot_spawn begin")
        add_log(12.10, "phase=reboot_ready begin; waiting for the reboot")
        add_log(12.20, "phase=kernel_access_finalize begin; reboot carrier ready; release pending")
        add_log(12.30, "phase=kernel_access_finalize status=0; access retired")
        add_log(12.36, "phase=reboot_release status=0 pid=7950; request submitted")

        if self.fail_engine:
            add(7.10, 902, ft=5, dec=0x1234, arena=0x5678, pid=434, uid=0)
            add_log(7.12, "privilege escalation failed stage=privilege_escalation status=5")
        else:
            # Diagnostic file chunks (debug-only) exercise ordered log assembly.
            diag_text = (
                "relaxin-diag: engine task queue entered\n"
                "relaxin-diag: bootstrap identity active\n"
                "relaxin-diag: launchd handoff complete\n"
                "relaxin-diag: reboot carrier requested\n"
                "relaxin-diag: end of buffered stream\n"
            ).encode("ascii")
            for idx in range((len(diag_text) + 23) // 24):
                chunk = diag_text[idx * 24:(idx + 1) * 24].ljust(24, b"\x00")
                w0, w1, w2 = struct.unpack("<QQQ", chunk)
                add(12.45 + idx * 0.002, 1200 + idx, ft=w0, dec=w1, arena=w2, pid=434, uid=0)

        # Native diagnostic chatter fills the 100-entry upstream ring after the
        # early structured probes. All critical evidence was already seen; the
        # durable local log must still contain the evicted codes.
        if not self.fail_engine:
            for n in range(60):
                self._noise(events, 6.42 + n * 0.095, n)
        events.sort(key=lambda pair: pair[0])
        self._events = events

    @staticmethod
    def _noise(events: list[tuple[float, dict[str, Any]]], t: float, n: int) -> None:
        text = f"engine trace checkpoint seq={n:03d} state=steady frame=arena"
        for code, w0, w1, w2 in _chunks_for_text(text, 2000, limit_chunks=11):
            events.append((t, {
                "received_at": "",
                "remote": "mock-ring",
                "data": {
                    "probe": "relaxin-loader-raw", "stage": "L1", "code": code,
                    "choma_ft": w0, "xpf_dec": w1, "arena": w2, "pid": 434, "uid": 0,
                },
            }))
        # received_at is assigned after sorting so noise entries are stable too.

    def _build_session_schedule(self) -> None:
        schedule = [
            (0.12, "preflight", "passed", "iOS 17.2.1 · safari · lockdown=off"),
            (0.25, "stage1", "running", "cassowary WebKit memory primitive"),
            (1.15, "stage1", "passed", "WASM read/write primitives active"),
            (1.25, "runtime", "passed", "PSNMWj · JSC 0x46f74000 · hasPAC=true"),
            (1.45, "stage2", "running", "loading seedbell_pre + seedbell"),
            (2.15, "stage2", "passed", "PAC round-trip OK qn=false; normal Stage3_VariantB route"),
            (2.45, "stage3", "running", "Variant B (cleaned) · TweakLoader bridge"),
            (3.20, "stage3", "passed", "Fed verified candidate payload · payload bridge is asynchronous"),
        ]
        self._session_schedule = [(t, {"type": "phase", "name": n, "status": s, "detail": d}) for t, n, s, d in schedule]

    def _advance(self) -> None:
        if self.started_mono is None or self.started_wall is None:
            return
        progress = self.progress
        while self._cursor < len(self._events) and self._events[self._cursor][0] <= progress:
            t, entry = self._events[self._cursor]
            if not entry["received_at"]:
                entry["received_at"] = self._wall(t)
            self._ring.append(entry)
            if len(self._ring) > 100:
                del self._ring[: len(self._ring) - 100]
            self._cursor += 1
        # Session events are idempotent to rebuild from the schedule.
        scheduled = [ev for t, ev in self._session_schedule if t <= progress]
        self._session_events = []
        for idx, ev in enumerate(scheduled, 1):
            when = self._wall(0) if not self._session_schedule else None
            # Derive stable wall time from the matching schedule entry.
            t_match = next((t for t, e in self._session_schedule if e is ev), 0.0)
            self._session_events.append({**ev, "ts": int((self.started_wall + timedelta(seconds=t_match)).timestamp() * 1000), "n": idx})
            self._last_session_ts = self._wall(t_match)

    async def fetch_probes(self) -> list[dict[str, Any]]:
        self._advance()
        return [dict(item) for item in self._ring]

    async def fetch_processes(self) -> list[dict[str, Any]]:
        baseline = [
            {"pid": 1, "name": "launchd"},
            {"pid": 33, "name": "SpringBoard"},
            {"pid": 501, "name": "MobileSafari"},
            {"pid": 502, "name": "backboardd"},
        ]
        if self.initial_jailbroken:
            return baseline + [{"pid": 611, "name": "jailbreakd"}, {"pid": 830, "name": "Sileo"}]
        if self.started_mono is not None and not self.fail_engine and self.progress >= 13.8:
            return [
                {"pid": 1, "name": "launchd"},
                {"pid": 611, "name": "jailbreakd"},
                {"pid": 622, "name": "SpringBoard"},
                {"pid": 652, "name": "backboardd"},
                {"pid": 830, "name": "Sileo"},
                {"pid": 848, "name": "MobileSafari"},
            ]
        return baseline

    async def fetch_sessions(self) -> list[dict[str, Any]]:
        self._advance()
        if self.started_mono is None or self.progress < 0.12:
            return []
        return [{
            "id": self.session_id,
            "created_at": self._wall(0.12),
            "updated_at": self._last_session_ts or self._wall(0.12),
            "mode": "full",
            "client": {"ua": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2_1 like Mac OS X) MockDevice"},
            "event_count": len(self._session_events),
        }]

    async def fetch_session(self, session_id: str) -> dict[str, Any] | None:
        self._advance()
        if session_id != self.session_id or self.started_mono is None or self.progress < 0.12:
            return None
        return {"id": self.session_id, "mode": "full", "events": list(self._session_events)}


class MockDeviceDriver:
    def __init__(self, scenario: MockScenario, emit: Callable[[dict[str, Any]], Any]) -> None:
        self.scenario = scenario
        self.emit = emit
        self._started = False

    async def start(self) -> None:
        self._started = True
        await self.emit({"kind": "info", "message": "MOCK 模拟模式：不连接真实 RSD，不启动中继"})
        await self.emit({"kind": "info", "message": "模拟 Safari 冷启动并打开本地 Coruna 页面"})
        self.scenario.trigger()
        await self.emit({"kind": "navigating"})
        await self.emit({"kind": "info", "message": "模拟 autopilot 已选择 full、确认授权并点击运行"})
        await self.emit({"kind": "navigated"})

    async def stop(self) -> None:
        self._started = False

    def request_early_stop(self) -> None:
        # The mock driver owns no RSD session or keepalive touches.
        self.scenario.early_stops += 1
