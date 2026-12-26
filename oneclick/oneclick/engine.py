from __future__ import annotations

import asyncio
import copy
import time
from collections import deque
from typing import Any, Awaitable, Callable

from . import __version__
from .config import Settings
from .driver import DriverStartError
from .processes import ProcessProviderError, detect_jailbroken
from .probes import ProbeInterpreter, probe_fingerprint
from .store import RunStore, iso_epoch, utc_now


PHASE_DEFS = [
    ("device_check", "设备检查", "DEVICE"),
    ("trigger", "触发设备", "TRIGGER"),
    ("handoff", "Stage 1 / 2 / 3 交接", "HANDOFF"),
    ("engine", "Engine Task 5-12", "ENGINE"),
    ("reboot", "用户态重启", "REBOOT"),
    ("persistence", "持久性检查", "VERIFY"),
]
PHASE_LABEL = {pid: label for pid, label, _ in PHASE_DEFS}
PHASE_PENDING_DETAIL = {
    "device_check": "等待检查设备",
    "trigger": "尚未触发设备",
    "handoff": "等待页面自动进入 full 模式",
    "engine": "等待外层宿主接管",
    "reboot": "等待 Engine Task 12",
    "persistence": "等待重启后的 jailbreakd 与 Sileo",
}

DRIVER_INFO_EVENTS: dict[str, tuple[str, str, str]] = {
    "connecting": ("debug", "正在建立 RSD 连接", "all"),
    "locking": ("debug", "复位屏幕：发送锁屏键建立冷启动起点", "all"),
    "waking": ("debug", "发送 Home 唤醒", "all"),
    "unlocking": ("debug", "底部上滑解锁", "all"),
    "launching_safari": ("info", "Safari 启动请求已发送", "key"),
    "focusing_address": ("debug", "聚焦 Safari 地址栏", "all"),
    "copying_url": ("debug", "写入一次性本地入口 URL 到设备剪贴板", "all"),
    "choosing_suggestion": ("debug", "选择键盘剪贴板 URL 建议", "all"),
    "navigated": ("debug", "导航手势已发送，等待页面脚本执行", "all"),
    "keepalive": ("debug", "资源同步保活触摸", "all"),
    "stopped": ("debug", "RSD 驱动已停止", "all"),
    "closed": ("debug", "RSD 会话已关闭", "all"),
}


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class RunAbort(Exception):
    def __init__(self, code: str, title: str, message: str, hint: str = "",
                 retry_safe: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.title = title
        self.message = message
        self.hint = hint
        self.retry_safe = retry_safe


class Orchestrator:
    def __init__(
        self,
        settings: Settings,
        *,
        probe_provider: Any,
        process_provider: Any,
        preflight: Any,
        driver_factory: Callable[[str, Any, Callable[[dict[str, Any]], Awaitable[None]]], Any],
        session_provider: Any = None,
        store: RunStore | None = None,
    ) -> None:
        self.settings = settings
        self.probe_provider = probe_provider
        self.process_provider = process_provider
        self.preflight_provider = preflight
        self.driver_factory = driver_factory
        self.session_provider = session_provider
        self.store = store or RunStore(settings.state_dir)
        self._seen_order: list[str] = self.store.load_seen()
        self._seen: set[str] = set(self._seen_order)
        self._rev = 0
        self._waiters: set[asyncio.Future[None]] = set()
        self._tasks: list[asyncio.Task[Any]] = []
        self._stopping = False
        self._started_at = time.monotonic()

        self.status = "checking"
        self.preflight: dict[str, Any] | None = None
        self.run: dict[str, Any] | None = None
        self.events: deque[dict[str, Any]] = deque(maxlen=900)
        self._event_seq = 0
        self._event_total = 0
        self.phases: dict[str, dict[str, Any]] = self._fresh_phases()
        self.engine: dict[str, Any] = self._fresh_engine()
        self.device: dict[str, Any] = {
            "source": "mock" if settings.mock else "pymobiledevice3",
            "checking": True,
            "reachable": None,
            "last_checked_at": None,
            "last_success_at": None,
            "error": None,
            "total_processes": None,
            "jailbroken": False,
            "jailbreakd_pid": None,
            "sileo_pid": None,
            "criterion": "none",
        }
        self.relay = {"mode": settings.relay_mode, "ready": False, "owned": False, "error": None}
        self.driver = {"running": False, "connected": False, "last_event": None}

        self._first_process_done = False
        self._first_preflight_done = False
        self._probe_errors = 0
        self._session_warned = False
        self._process_failures = 0
        self._lock = asyncio.Lock()
        self._sync_lock = asyncio.Lock()
        self._run_task: asyncio.Task[Any] | None = None
        self._driver: Any = None
        self._run_dir: Any = None
        self._active_run_id: str | None = None
        self._recording_run = False
        self._accept_probes = False
        self._terminal = False
        self._terminal_event = asyncio.Event()
        self._trigger_committed = False
        self._outer_seen = False
        self._engine_seen = False
        self._reboot_signaled = False
        self._interpreter: Any = None
        self._browser_session_id: str | None = None
        self._known_session_ids: set[str] = set()
        self._browser_seen_n = 0
        self._browser_phases: dict[str, dict[str, str]] = {}
        self._last_persist_mono = 0.0
        self._sileo_only_logged = False
        self._driver_persist_events = True
        self._driver_early_stop_sent = False

    # ------------------------------- lifecycle -------------------------------

    async def start(self) -> None:
        if self._tasks:
            return
        self._stopping = False
        self._tasks = [
            asyncio.create_task(self._probe_loop(), name="oneclick-probe-loop"),
            asyncio.create_task(self._process_loop(), name="oneclick-process-loop"),
            asyncio.create_task(self._preflight_loop(), name="oneclick-preflight-loop"),
            asyncio.create_task(self._session_loop(), name="oneclick-session-loop"),
        ]

    async def shutdown(self) -> None:
        self._stopping = True
        run_task = self._run_task
        if run_task is not None and not run_task.done():
            run_task.cancel()
            try:
                await asyncio.wait_for(asyncio.shield(run_task), 8.0)
            except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                pass
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks = []
        self._wake_waiters()

    async def wait_initialized(self, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._first_process_done and self._first_preflight_done:
                return
            await asyncio.sleep(0.005)
        raise TimeoutError("orchestrator did not finish initial checks")

    async def wait_for(self, predicate: Callable[[], bool], timeout: float = 8.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            await asyncio.sleep(0.005)
        return predicate()

    def _touch(self) -> None:
        self._rev += 1
        self._wake_waiters()

    def _wake_waiters(self) -> None:
        waiters = list(self._waiters)
        self._waiters.clear()
        for fut in waiters:
            if not fut.done():
                fut.set_result(None)

    async def wait_for_revision(self, after: int, timeout: float = 10.0) -> bool:
        if self._rev != after:
            return True
        fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._waiters.add(fut)
        try:
            await asyncio.wait_for(fut, timeout)
            return True
        except asyncio.TimeoutError:
            return False
        finally:
            self._waiters.discard(fut)

    # ------------------------------- factories -------------------------------

    @classmethod
    def build(cls, settings: Settings, http_session: Any = None) -> "Orchestrator":
        if settings.mock:
            from .mock import MockDeviceDriver, MockScenario
            from .preflight import MockPreflight
            scenario = MockScenario(settings.mock_speed)

            def factory(run_id: str, run_dir: Any, emit: Any) -> Any:
                return MockDeviceDriver(scenario, emit)

            return cls(
                settings, probe_provider=scenario, process_provider=scenario,
                preflight=MockPreflight(), driver_factory=factory, session_provider=scenario,
            )
        from .driver import RealDeviceDriver
        from .preflight import LivePreflight
        from .processes import RealProcessProvider
        from .providers import HttpProbeProvider, HttpSessionProvider

        if http_session is None:
            raise RuntimeError("real mode requires the shared aiohttp ClientSession")
        probe_provider = HttpProbeProvider(http_session, settings)
        process_provider = RealProcessProvider(settings)
        session_provider = HttpSessionProvider(http_session, settings)
        preflight = LivePreflight(settings, http_session)

        def factory(run_id: str, run_dir: Any, emit: Any) -> Any:
            return RealDeviceDriver(settings, run_id, run_dir, emit)

        return cls(
            settings, probe_provider=probe_provider, process_provider=process_provider,
            preflight=preflight, driver_factory=factory, session_provider=session_provider,
        )

    # ------------------------------- internals -------------------------------

    @staticmethod
    def _fresh_phases() -> dict[str, dict[str, Any]]:
        return {
            pid: {"id": pid, "label": label, "tag": tag, "state": "pending",
                  "detail": PHASE_PENDING_DETAIL[pid], "started_at": None, "finished_at": None}
            for pid, label, tag in PHASE_DEFS
        }

    @staticmethod
    def _fresh_engine() -> dict[str, Any]:
        return {
            "seen": False, "position": 0, "count": 12, "stage": None, "status": None,
            "task": None, "task_zh": None, "status_text": None, "completed": False,
            "detect": None, "available": None, "root_hidden": None, "installed_basebin": None,
            "last_update_at": None, "last_heartbeat_at": None, "last_milestone": None,
        }

    def _fresh_driver(self) -> dict[str, Any]:
        return {"running": False, "connected": False, "last_event": None}

    def _now_iso(self) -> str:
        return utc_now()

    def _elapsed_ms(self, now_iso: str | None = None) -> int:
        if not self.run or not self.run.get("started_at"):
            return 0
        start = iso_epoch(self.run["started_at"]) or 0.0
        end_iso = self.run.get("finished_at")
        end = iso_epoch(end_iso) if end_iso else iso_epoch(now_iso or self._now_iso())
        return max(0, int(((end or start) - start) * 1000))

    async def _emit(self, kind: str, level: str, message: str, *, visibility: str = "key",
                    phase: str | None = None, raw_code: int | None = None) -> dict[str, Any]:
        now = self._now_iso()
        self._event_seq += 1
        self._event_total += 1
        event: dict[str, Any] = {
            "seq": self._event_seq,
            "ts": now,
            "elapsed_ms": self._elapsed_ms(now),
            "kind": kind,
            "level": level,
            "visibility": visibility,
            "message": message,
        }
        if phase:
            event["phase"] = phase
        if raw_code is not None:
            event["raw_code"] = raw_code
        self.events.append(event)
        if self._recording_run and self._active_run_id:
            self.store.append_event(self._active_run_id, event)
        self._touch()
        return event

    def _set_phase(self, phase_id: str, state: str, detail: str | None = None) -> bool:
        phase = self.phases[phase_id]
        changed = phase["state"] != state
        now = self._now_iso()
        phase["state"] = state
        if detail is not None and phase.get("detail") != detail:
            phase["detail"] = detail
            changed = True
        if changed and state == "running" and not phase.get("started_at"):
            phase["started_at"] = now
        if changed and state in ("passed", "failed", "skipped") and not phase.get("finished_at"):
            phase["finished_at"] = now
        return changed

    def _persist(self, force: bool = False) -> None:
        if not self.run or not self._active_run_id:
            return
        now = time.monotonic()
        if not force and now - self._last_persist_mono < 0.15:
            return
        self._last_persist_mono = now
        self.run["phases"] = {k: copy.deepcopy(v) for k, v in self.phases.items()}
        self.run["engine"] = copy.deepcopy(self.engine)
        self.run["artifacts"]["last_event_seq"] = self._event_seq
        self.store.save_run(self.run)

    # --------------------------- background loops ----------------------------

    async def _probe_loop(self) -> None:
        while not self._stopping:
            try:
                await self.sync_probes_once()
                self._probe_errors = 0
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._probe_errors += 1
                if self.status == "running" and self._probe_errors in (1, 10, 30):
                    await self._emit(
                        "transport", "warn",
                        f"探针 API 暂时不可用（{type(exc).__name__}），本轮不会据此判定失败，继续重试只读轮询。",
                        visibility="all",
                    )
            await asyncio.sleep(self.settings.poll_interval)

    async def _process_loop(self) -> None:
        while not self._stopping:
            try:
                await self.sync_process_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            interval = self.settings.process_interval
            if self.status != "running" and not self.settings.mock:
                interval = max(4.0, interval * 2.0)
            await asyncio.sleep(interval)

    async def _preflight_loop(self) -> None:
        while not self._stopping:
            try:
                result = await self.preflight_provider.run(force=True)
                if not isinstance(result, dict):
                    raise ValueError("preflight returned non-object")
                result.setdefault("checked_at", self._now_iso())
                previous = self.preflight
                self.preflight = result
                if not self._first_preflight_done:
                    self._first_preflight_done = True
                if self.status in ("idle", "error") and previous is not None:
                    if bool(previous.get("ready")) != bool(result.get("ready")):
                        if result.get("ready"):
                            await self._emit("preflight", "success", "前置条件已全部通过，可以触发。")
                        else:
                            failed = [c.get("label", "") for c in result.get("checks", []) if not c.get("ok")]
                            await self._emit("preflight", "warn", "前置条件发生变化：" + "、".join(failed[:3]))
                self._touch()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.preflight = {
                    "ready": False, "mode": "real" if not self.settings.mock else "mock",
                    "checked_at": self._now_iso(),
                    "checks": [{"id": "preflight_error", "label": "预检执行失败", "ok": False,
                                "detail": f"{type(exc).__name__}: {str(exc)[:160]}", "blocking": True}],
                }
                self._first_preflight_done = True
                self._touch()
            await asyncio.sleep(self.settings.preflight_interval)

    async def _session_loop(self) -> None:
        while not self._stopping:
            if self.status == "running" and self.session_provider is not None:
                try:
                    await self.sync_sessions_once()
                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass
                await asyncio.sleep(self.settings.session_interval)
            else:
                await asyncio.sleep(min(0.2, max(0.02, self.settings.session_interval)))

    # ----------------------------- probe ingest ------------------------------

    async def sync_probes_once(self) -> int:
        async with self._sync_lock:
            entries = await self.probe_provider.fetch_probes()
            if not isinstance(entries, list):
                raise ValueError("probe provider returned non-list")
            new_items: list[tuple[str, dict[str, Any]]] = []
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                fp = probe_fingerprint(entry)
                if fp in self._seen:
                    continue
                self._seen.add(fp)
                self._seen_order.append(fp)
                new_items.append((fp, entry))
            if not new_items:
                return 0
            now = self._now_iso()
            active = bool(self.status == "running" and self.run and self._accept_probes
                          and self._active_run_id)
            if active:
                self.store.append_snapshot(self._active_run_id, {
                    "fetched_at": now, "upstream_count": len(entries),
                    "new_fingerprints": [fp for fp, _ in new_items], "probes": entries,
                })
            for fp, entry in new_items:
                if active and self._active_run_id:
                    self.run["artifacts"]["probes"] += 1
                    self.store.append_probe(self._active_run_id, {
                        "fingerprint": fp, "first_seen_at": now, "entry": entry,
                    })
                    translated = self._interpreter.feed(entry)
                    for item in translated:
                        await self._handle_translated(item)
                    if self.status != "running":
                        active = False
                        continue
                else:
                    self.store.append_background_probe({
                        "fingerprint": fp, "first_seen_at": now, "entry": entry,
                    })
            self.store.save_seen(self._seen_order)
            self._persist()
            return len(new_items)

    async def _handle_translated(self, item: dict[str, Any]) -> None:
        hints = item.get("hints") or {}
        await self._emit(
            item.get("kind", "probe"), item.get("level", "info"), item.get("message", ""),
            visibility=item.get("visibility", "key"), phase=item.get("phase"),
            raw_code=item.get("raw_code"),
        )
        if self.status == "running":
            await self._apply_hints(hints)

    async def _apply_hints(self, hints: dict[str, Any]) -> None:
        if any(key in hints for key in ("outer", "heartbeat", "update", "completion", "reboot_signal")):
            # Native handoff is visible: stop HID keepalive touches immediately
            # and let the RSD helper close its session. The relay stays up.
            self._request_driver_early_stop()
        if "outer" in hints:
            info = hints["outer"]
            self._outer_seen = True
            self._current_phase_pass("trigger", "Safari 已在设备上完成自动触发")
            self._current_phase_pass("handoff", f"外层宿主接管 · SpringBoard pid {info.get('pid')}")
            if self.phases["engine"]["state"] == "pending":
                self._set_phase("engine", "running", "外层宿主已接管，等待 Engine 进度或心跳")
                self._touch()
            self._persist(force=True)
        if "heartbeat" in hints:
            hb = hints["heartbeat"]
            changed = (self.engine.get("detect") != hb["detect"]
                       or self.engine.get("available") != hb["available"]
                       or self.engine.get("root_hidden") != hb["root_hidden"]
                       or self.engine.get("installed_basebin") != hb["installed_basebin"])
            self.engine["seen"] = True
            self._engine_seen = True
            self.engine.update({
                "detect": hb["detect"], "available": hb["available"],
                "root_hidden": hb["root_hidden"], "installed_basebin": hb["installed_basebin"],
                "last_heartbeat_at": self._now_iso(),
            })
            if self.phases["engine"]["state"] == "pending":
                self._set_phase("engine", "running", "Engine 心跳已出现，等待任务更新")
            if changed and hb["detect"] and hb["available"]:
                await self._emit(
                    "heartbeat", "info",
                    "Engine 心跳变化 · detectJailbroken=1 · isAvailable=1",
                    phase="engine",
                )
            self._persist()
        if "update" in hints:
            upd = hints["update"]
            self._ensure_late_handoff("Engine 更新已出现，确认父链已交接")
            self._engine_seen = True
            self.engine["seen"] = True
            self.engine.update({
                "position": upd["position"], "count": upd["count"], "stage": upd["stage"],
                "status": upd["status"], "task": upd["task"], "task_zh": upd["task_zh"],
                "status_text": upd["status_text"], "last_update_at": self._now_iso(),
            })
            if upd["status"] not in (0, 1):
                await self._fail_run(
                    "engine_task_failed", "Engine 任务失败",
                    f"Task {upd['position']}/{upd['count']} {upd['task_zh']} 报告异常状态 {upd['status']}。",
                    "不要自动重试。内核状态可能已改变；先检查设备与 Engine 日志，必要时重启并复核进程。",
                    retry_safe=False,
                )
                return
            if upd["position"] >= 12:
                self.engine["completed"] = True
                self._set_phase("engine", "passed", "Task 12 已进入用户态重启阶段")
                if self.phases["reboot"]["state"] in ("pending", "running"):
                    self._set_phase("reboot", "running", "用户态重启进行中，等待新进程出现")
            else:
                detail = f"{upd['task_zh']} · {upd['position']}/{upd['count']} {upd['status_text']}"
                self._set_phase("engine", "running", detail)
            self._persist(force=True)
        if "adopt" in hints:
            adopt = hints["adopt"]
            if adopt.get("stage") == "verified" and not adopt.get("ok"):
                await self._fail_run(
                    "privilege_helper_failed", "提权 helper 未通过",
                    f"宿主凭据 helper 返回 rc={adopt.get('rc')}，rollback={adopt.get('rollback')}。",
                    "不要自动重试。内核状态可能已改变；检查设备当前状态后再决定恢复步骤。",
                    retry_safe=False,
                )
                return
            if adopt.get("stage") == "verified" and adopt.get("ok"):
                self._set_phase("engine", "running", "Task 5 提权 helper 成功，等待官方任务队列继续")
            self._persist()
        if "completion" in hints:
            comp = hints["completion"]
            if comp.get("error_code"):
                await self._fail_run(
                    "engine_error", "Engine 返回错误",
                    f"完成回调报告错误码 {comp['error_code']}（pid {comp.get('pid')}）。",
                    "不要自动重试。查看上方原生日志与错误描述，确认设备是否已重启或已修改内核状态。",
                    retry_safe=False,
                )
                return
            self.engine["completed"] = True
            self._set_phase("engine", "passed", "Engine 完成回调无错误")
            if self.phases["reboot"]["state"] in ("pending", "running"):
                self._set_phase("reboot", "running", "等待用户态重启后的新进程")
            self._persist(force=True)
        if "milestone" in hints:
            try:
                milestone = int(hints["milestone"])
                self.engine["last_milestone"] = max(int(self.engine.get("last_milestone") or 0), milestone)
            except (TypeError, ValueError):
                pass
        if hints.get("reboot_signal"):
            self._reboot_signaled = True
            self._ensure_late_handoff("Engine 已进入重启阶段，确认父链已完成")
            self.engine["completed"] = True
            if self.phases["engine"]["state"] != "passed":
                self._set_phase("engine", "passed", "Task 12 重启载体已启动")
            if self.phases["reboot"]["state"] in ("pending", "running"):
                self._set_phase("reboot", "running", "用户态重启进行中，等待新进程出现")
            self._persist(force=True)
        if "native_failure" in hints:
            self.engine["last_native_failure"] = hints["native_failure"]

    def _current_phase_pass(self, phase_id: str, detail: str) -> None:
        phase = self.phases[phase_id]
        if phase["state"] != "passed":
            self._set_phase(phase_id, "passed", detail)
            self._touch()

    def _ensure_late_handoff(self, detail: str) -> None:
        if self.phases["trigger"]["state"] != "passed":
            self._set_phase("trigger", "passed", "页面已加载并触发 full 模式")
        if self.phases["handoff"]["state"] != "passed":
            self._set_phase("handoff", "passed", detail)
        if self.phases["device_check"]["state"] in ("pending", "running"):
            self._set_phase("device_check", "passed", "设备检查通过")

    # ---------------------------- process polling ----------------------------

    async def sync_process_once(self, raise_errors: bool = False) -> bool:
        now = self._now_iso()
        self.device["checking"] = True
        try:
            processes = await self.process_provider.fetch_processes()
            if not isinstance(processes, list):
                raise ValueError("process provider returned non-list")
        except Exception as exc:
            self._first_process_done = True
            previous_reach = self.device.get("reachable")
            was_jbd = bool(self.device.get("jailbroken"))
            message = str(exc) if isinstance(exc, ProcessProviderError) else type(exc).__name__
            self.device.update({
                "checking": False, "reachable": False, "last_checked_at": now,
                "error": message[:240], "source": "mock" if self.settings.mock else "pymobiledevice3",
            })
            self._process_failures += 1
            if self.status == "checking":
                self.status = "idle"
            if previous_reach is not False and (self.status in ("running", "idle")):
                await self._emit(
                    "device", "warn", f"设备进程探测失败：{message[:160]}", visibility="all",
                )
            if was_jbd and self.status == "jailbroken" and self._process_failures >= 3:
                self.status = "idle"
            self._touch()
            if raise_errors:
                raise ProcessProviderError(message) from exc
            return False

        self._process_failures = 0
        det = detect_jailbroken(processes)
        previous = (self.device.get("reachable"), self.device.get("jailbreakd_pid"),
                    self.device.get("sileo_pid"), bool(self.device.get("jailbroken")))
        self.device.update({
            "checking": False, "reachable": True, "last_checked_at": now,
            "last_success_at": now, "error": None, "total_processes": len(processes),
            **det,
        })
        first = not self._first_process_done
        self._first_process_done = True
        current = (True, det["jailbreakd_pid"], det["sileo_pid"], det["jailbroken"])
        changed = previous != current
        if self.status == "checking":
            self.status = "jailbroken" if det["jailbroken"] else "idle"
        elif self.status == "idle" and det["jailbroken"]:
            self.status = "jailbroken"
            await self._emit(
                "device", "success",
                f"检测到设备已越狱 · {self._describe_processes(det)}；不会重新触发。",
            )
        elif self.status == "jailbroken" and not det["jailbroken"]:
            # A transient disconnect or reboot can hide processes briefly.
            if self._process_failures >= 2:
                self.status = "idle"
        if self.status == "running":
            await self._handle_running_processes(det)
        elif changed and not first:
            if self.status in ("idle", "jailbroken"):
                await self._emit(
                    "device", "info",
                    f"设备进程状态变化 · {self._describe_processes(det)}",
                    visibility="all",
                )
        self._touch()
        return True

    @staticmethod
    def _describe_processes(det: dict[str, Any]) -> str:
        jbd = det.get("jailbreakd_pid")
        sileo = det.get("sileo_pid")
        if jbd is not None and sileo is not None:
            return f"jailbreakd PID {jbd} · Sileo PID {sileo}"
        if jbd is not None:
            return f"jailbreakd PID {jbd} · 未检测到 Sileo"
        if sileo is not None:
            return f"Sileo PID {sileo} · 未检测到 jailbreakd"
        return "未检测到 jailbreakd 或 Sileo"

    async def _handle_running_processes(self, det: dict[str, Any]) -> None:
        if det["jailbreakd_pid"] is not None:
            linked = self._outer_seen or self._engine_seen or self._reboot_signaled or self.engine.get("position", 0) > 0
            if linked:
                # The process loop and probe loop run independently. A fast
                # reboot can expose jailbreakd before the last probe poll has
                # consumed the final Task 12 update and diagnostic chunks.
                # Drain what the upstream has already published, then flush
                # buffered native/diag lines before freezing terminal state.
                # This only reads probes; it never delays on new events.
                for _ in range(4):
                    if await self.sync_probes_once() == 0:
                        break
                if self.status == "running":
                    for item in self._interpreter.flush():
                        await self._handle_translated(item)
                if self.status != "running":
                    return
                await self._mark_success(det)
            else:
                await self._emit(
                    "device", "info",
                    "检测到 jailbreakd，但尚无本次运行的交接或重启证据，继续观察。",
                    visibility="all",
                )
        elif det["sileo_pid"] is not None and not self._sileo_only_logged:
            self._sileo_only_logged = True
            await self._emit(
                "device", "info", f"检测到 Sileo（PID {det['sileo_pid']}），继续等待 jailbreakd。",
                phase="persistence",
            )
            if self.phases["persistence"]["state"] == "pending":
                self._set_phase("persistence", "running", "已检测到 Sileo，等待 jailbreakd")
                self._touch()

    # --------------------------- browser sessions ----------------------------

    async def sync_sessions_once(self) -> None:
        if self.session_provider is None or self.status != "running" or not self.run:
            return
        if not self._trigger_committed and self._browser_session_id is None:
            # A new full session can only be ours after navigation was sent.
            return
        try:
            summaries = await self.session_provider.fetch_sessions()
        except Exception as exc:
            if not self._session_warned:
                self._session_warned = True
                await self._emit("page", "warn",
                                 f"页面会话 API 暂不可用（{type(exc).__name__}）；原生探针与进程验收不受影响。",
                                 visibility="all")
            return
        if not isinstance(summaries, list):
            return
        if self._browser_session_id is None:
            started_epoch = iso_epoch(self.run.get("started_at")) or 0.0
            candidates: list[tuple[float, dict[str, Any]]] = []
            for summary in summaries:
                if not isinstance(summary, dict):
                    continue
                sid = summary.get("id")
                if not isinstance(sid, str) or sid in self._known_session_ids:
                    continue
                if str(summary.get("mode", "")).lower() != "full":
                    self._known_session_ids.add(sid)
                    continue
                ua = (summary.get("client") or {}).get("ua", "")
                if "iPhone" not in str(ua):
                    continue
                created = iso_epoch(summary.get("created_at"))
                if created is not None and created < started_epoch - 2.0:
                    self._known_session_ids.add(sid)
                    continue
                candidates.append((created or 0.0, summary))
            if candidates:
                candidates.sort(key=lambda item: item[0], reverse=True)
                chosen = candidates[0][1]
                self._browser_session_id = chosen["id"]
                self._known_session_ids.add(chosen["id"])
                self._ensure_late_handoff("页面开始自动执行 Stage 1 / 2 / 3")
                self._set_phase("trigger", "passed", "Safari 已加载页面并自动进入 full 模式")
                self._set_phase("handoff", "running", "页面脚本已启动，等待 Stage 1 / 2 / 3")
                await self._emit(
                    "page", "info",
                    "设备页面已自动选择 full、确认授权并创建运行会话。",
                    phase="trigger",
                )
                self._persist(force=True)
        if self._browser_session_id is None:
            return
        try:
            document = await self.session_provider.fetch_session(self._browser_session_id)
        except Exception:
            return
        if not isinstance(document, dict):
            return
        events = document.get("events")
        if not isinstance(events, list):
            return
        for event in events:
            if not isinstance(event, dict):
                continue
            n = event.get("n")
            if not isinstance(n, int) or n <= self._browser_seen_n:
                continue
            self._browser_seen_n = n
            if event.get("type") == "phase":
                await self._handle_browser_phase(event)
            elif event.get("type") in ("error", "result") and self.status == "running":
                if event.get("type") == "result" and event.get("code") in (None, 0):
                    continue
                text = str(event.get("error") or event.get("message") or "").strip()
                if text:
                    await self._emit("page", "warn", f"[页面] {text[:400]}", visibility="all")

    async def _handle_browser_phase(self, event: dict[str, Any]) -> None:
        name = str(event.get("name") or "")
        status = str(event.get("status") or "")
        detail = str(event.get("detail") or "").strip()[:360]
        if name not in ("preflight", "stage1", "runtime", "stage2", "stage3"):
            return
        labels = {
            "preflight": "预检", "stage1": "Stage 1", "runtime": "运行时 / PAC",
            "stage2": "Stage 2", "stage3": "Stage 3",
        }
        self._browser_phases[name] = {"status": status, "detail": detail}
        if status == "failed" or (status == "stopped" and name == "stage3"):
            await self._emit("page", "error", f"[页面] {labels[name]} {status} · {detail}", phase="handoff")
            await self._fail_run(
                "browser_stage_failed", f"页面 {labels[name]} 未通过",
                f"设备页面报告 {labels[name]} {status}：{detail or '无详情'}",
                "不要自动重试。页面已开始高侵入利用链；先检查设备屏幕、进程与原生探针。",
                retry_safe=False,
            )
            return
        if self.status != "running":
            return
        level = "success" if status == "passed" else "warn" if status == "attention" else "info"
        if status in ("running", "passed", "attention"):
            await self._emit("page", level, f"[页面] {labels[name]} · {detail or status}", phase="handoff")
        handoff = self.phases["handoff"]
        if name in ("stage1", "runtime", "stage2", "stage3"):
            self._ensure_late_handoff("页面自动触发已开始")
            if self._browser_session_id is not None:
                self._set_phase("trigger", "passed", "Safari 已加载页面并自动进入 full 模式")
            if status == "running":
                self._set_phase("handoff", "running", f"{labels[name]} 运行中 · {detail[:100]}")
            elif status == "passed":
                if name in ("stage1", "runtime"):
                    self._set_phase("handoff", "running", "Stage 1 通过 · 等待 Stage 2")
                elif name == "stage2":
                    self._set_phase("handoff", "running", "Stage 2 通过 · 等待 Stage 3")
                elif name == "stage3":
                    self._set_phase("handoff", "running", "Stage 3 已交接 · 等待外层宿主 code 0")
            elif status == "attention":
                self._set_phase("handoff", "running", f"{labels[name]} 已发出 · 等待原生宿主探针")
            self._persist()
        elif name == "preflight" and status == "passed":
            self._set_phase("trigger", "running", "页面预检通过，等待自动选择 full 并运行")
            self._persist()

    # --------------------------- terminal transitions ------------------------

    async def _finish_no_run_jailbroken(self, det: dict[str, Any]) -> None:
        if not self.run or self.status != "running":
            return
        now = self._now_iso()
        self._set_phase("device_check", "passed", "设备已在线且已处于越狱状态")
        for pid in ("trigger", "handoff", "engine", "reboot", "persistence"):
            self._set_phase(pid, "skipped", "已越狱，未重新触发")
        names = self._describe_processes(det)
        await self._emit("device", "success", f"设备已越狱 · {names}；本次没有触发任何载荷。", phase="persistence")
        self.run["status"] = "jailbroken"
        self.run["finished_at"] = now
        self.run["result"] = {
            "success": True, "already_jailbroken": True, "criterion": det["criterion"],
            "jailbreakd_pid": det["jailbreakd_pid"], "sileo_pid": det["sileo_pid"],
            "source": self.device["source"], "verified_at": now,
        }
        self.status = "jailbroken"
        self._accept_probes = False
        self._terminal = True
        self._terminal_event.set()
        self._persist(force=True)
        self._touch()

    async def _mark_success(self, det: dict[str, Any]) -> None:
        if self.status != "running" or not self.run:
            return
        now = self._now_iso()
        for pid in ("device_check", "trigger", "handoff", "engine", "reboot"):
            phase = self.phases[pid]
            if phase["state"] != "passed":
                fallback = {
                    "device_check": "设备检查通过",
                    "trigger": "页面已在设备上自动触发",
                    "handoff": "重启后进程证据确认原生链路完成",
                    "engine": "重启后进程证据确认 Engine 链路完成",
                    "reboot": "检测到重启后的新用户态进程",
                }[pid]
                self._set_phase(pid, "passed", phase["detail"] if phase["state"] == "running" and phase["detail"] else fallback)
                if pid in ("engine", "reboot"):
                    self.phases[pid]["detail"] = fallback
        names = self._describe_processes(det)
        self._set_phase("persistence", "passed", f"重启后检测到 {names}")
        await self._emit(
            "verify", "success",
            f"持久性验收通过 · {names} · 只读进程来源：{self.device['source']}",
            phase="persistence",
        )
        self.run["status"] = "success"
        self.run["finished_at"] = now
        self.run["result"] = {
            "success": True, "criterion": det["criterion"],
            "jailbreakd_pid": det["jailbreakd_pid"], "sileo_pid": det["sileo_pid"],
            "source": self.device["source"], "verified_at": now,
            "jailbreakd_sileo_both": det["jailbreakd_pid"] is not None and det["sileo_pid"] is not None,
        }
        self.status = "success"
        self._accept_probes = False
        self._terminal = True
        self._terminal_event.set()
        self._persist(force=True)
        self._touch()

    async def _fail_run(self, code: str, title: str, message: str, hint: str = "",
                        retry_safe: bool = False) -> None:
        if self.status != "running" or not self.run:
            return
        now = self._now_iso()
        phase_id = next((pid for pid, _, _ in PHASE_DEFS if self.phases[pid]["state"] == "running"), None)
        if phase_id:
            self._set_phase(phase_id, "failed", message[:220])
        error = {"code": code, "title": title, "message": message, "hint": hint,
                 "retry_safe": bool(retry_safe), "phase": phase_id, "at": now}
        self.run["error"] = error
        await self._emit("run_error", "error", f"{title} · {message}", phase=phase_id)
        self.run["status"] = "error"
        self.run["finished_at"] = now
        self.status = "error"
        self._accept_probes = False
        self._terminal = True
        self._terminal_event.set()
        self._persist(force=True)
        self._touch()

    # ------------------------------ driver events ----------------------------

    async def _on_driver_event(self, event: dict[str, Any]) -> None:
        kind = str(event.get("kind") or "")
        if kind in DRIVER_INFO_EVENTS:
            level, message, visibility = DRIVER_INFO_EVENTS[kind]
            if self.status == "running":
                if kind == "keepalive":
                    message = f"资源同步保活触摸 #{event.get('seq', '?')}"
                await self._emit("driver", level, message, visibility=visibility, phase="trigger")
            return
        if kind == "connected":
            self.driver["connected"] = True
            if self.status == "running":
                await self._emit("driver", "info", "RSD 已连接，开始冷启动解锁流程", phase="trigger")
            self._touch()
            return
        if kind == "navigating":
            if self.status == "running" and self.run:
                self._trigger_committed = True
                if not self.run.get("triggered_at"):
                    self.run["triggered_at"] = self._now_iso()
                self._set_phase("trigger", "running", "已提交本地 Coruna 页面，等待页面自动触发")
                await self._emit("driver", "info", "已提交本地 Coruna 页面，等待 full 模式自动触发", phase="trigger")
                self._persist(force=True)
            return
        if kind == "info":
            if self.status == "running":
                await self._emit("driver", "info", str(event.get("message") or "")[:400])
            return
        if kind == "debug":
            if self.status == "running":
                await self._emit("driver", "debug", str(event.get("message") or "")[:400], visibility="all")
            return
        if kind == "fatal":
            if self.status == "running":
                error = str(event.get("error") or "unknown_driver_error")[:240]
                await self._fail_run(
                    "driver_failed", "设备自动化未完成",
                    f"RSD 驱动报告：{error}",
                    "设备尚未被确认接管时先检查 RSD 地址、屏幕与配对；若已提交导航，请不要自动重试，先确认设备实际状态。",
                    retry_safe=not self._trigger_committed,
                )
            return
        if kind == "driver_exit":
            if self.status == "running":
                rc = event.get("returncode")
                await self._fail_run(
                    "driver_exited", "设备自动化提前退出",
                    f"RSD 驱动退出，返回码 {rc}；未取得成功证据。",
                    "查看本次运行的 driver.stderr.log。若已开始内核修改，不要自动重试。",
                    retry_safe=not self._trigger_committed,
                )
            return
        if kind == "op_error":
            if self.status == "running":
                await self._emit("driver", "warn", f"自动化动作失败：{str(event.get('error') or '')[:180]}", visibility="all")
            return

    def _request_driver_early_stop(self) -> None:
        if self._driver_early_stop_sent or self._driver is None:
            return
        fn = getattr(self._driver, "request_early_stop", None)
        if callable(fn):
            try:
                fn()
                self._driver_early_stop_sent = True
            except Exception:
                pass

    # ------------------------------- run entry -------------------------------

    async def start_run(self, confirm: Any) -> dict[str, Any]:
        if confirm is not True:
            raise ApiError(400, "confirm_required", "必须确认设备为本人所有或已获明确授权（confirm=true）。")
        async with self._lock:
            if self._stopping:
                raise ApiError(503, "stopping", "后端正在停止。")
            if self.status == "running":
                return {"accepted": False, "reason": "already_running", "run_id": self.run["id"] if self.run else None}
            if self.status in ("success", "jailbroken"):
                return {"accepted": False, "reason": "already_jailbroken", "run_id": self.run["id"] if self.run else None}
            if self.status == "error":
                current = self.run or {}
                if not (current.get("error") or {}).get("retry_safe"):
                    raise ApiError(
                        409, "retry_not_allowed",
                        "上一次运行已进入触发或内核阶段，已锁定自动重试。请人工检查设备与进程；必要时重启后端释放锁定。",
                    )
            # A terminal event is published just before _execute_run's finally
            # stops the driver. Let that task finish so a manual safe retry
            # cannot race its cleanup or have its state overwritten.
            old_task = self._run_task
            if old_task is not None and not old_task.done() and old_task is not asyncio.current_task():
                try:
                    await asyncio.shield(old_task)
                except (asyncio.CancelledError, Exception):
                    pass
            run_id = self.store.new_run_id()
            now = self._now_iso()
            self.phases = self._fresh_phases()
            self.engine = self._fresh_engine()
            self.driver = self._fresh_driver()
            self.relay = {"mode": self.settings.relay_mode, "ready": False, "owned": False, "error": None}
            self.run = {
                "id": run_id, "mock": bool(self.settings.mock), "status": "running",
                "started_at": now, "triggered_at": None, "finished_at": None,
                "error": None, "result": None,
                "artifacts": {"probes": 0, "events": 0, "snapshots": 0, "last_event_seq": self._event_seq},
            }
            self._run_dir = self.store.create_run(self.run)
            self._active_run_id = run_id
            self._recording_run = True
            self._accept_probes = False
            self._terminal = False
            self._terminal_event = asyncio.Event()
            self._trigger_committed = False
            self._outer_seen = False
            self._engine_seen = False
            self._reboot_signaled = False
            self._browser_session_id = None
            self._known_session_ids = set()
            self._browser_seen_n = 0
            self._browser_phases = {}
            self._sileo_only_logged = False
            self._session_warned = False
            self._last_persist_mono = 0.0
            self._driver_early_stop_sent = False
            self._interpreter = ProbeInterpreter()
            self.events.clear()
            self.status = "running"
            self._touch()
            self._run_task = asyncio.create_task(self._execute_run(run_id), name=f"oneclick-run-{run_id}")
            return {"accepted": True, "reason": "started", "run_id": run_id}

    async def _execute_run(self, run_id: str) -> None:
        driver = None
        try:
            self._set_phase("device_check", "running", "只读读取设备进程列表")
            await self._emit("phase", "info", "开始设备检查 · 只读进程探测", phase="device_check")
            self._persist(force=True)
            try:
                await self.sync_process_once(raise_errors=True)
            except ProcessProviderError as exc:
                raise RunAbort(
                    "device_unreachable", "无法连接设备",
                    f"只读进程探测失败：{str(exc)[:180]}",
                    "检查 ONECLICK_RSD_ADDR、设备网络与 RemotePairing 状态；本次未触发任何载荷。",
                    retry_safe=True,
                ) from exc
            if self.status != "running":
                return
            if self.device["jailbroken"]:
                await self._finish_no_run_jailbroken({
                    "criterion": self.device["criterion"],
                    "jailbreakd_pid": self.device["jailbreakd_pid"],
                    "sileo_pid": self.device["sileo_pid"],
                })
                return
            if not self.device["reachable"]:
                raise RunAbort(
                    "device_unreachable", "无法连接设备", "只读进程探测未返回有效列表。",
                    "检查设备网络与配对状态；本次未触发任何载荷。", retry_safe=True,
                )
            self._set_phase(
                "device_check", "passed",
                f"设备在线 · {self.device.get('total_processes') or 0} 个进程 · 未检测到 jailbreakd",
            )
            await self._emit("phase", "success", "设备检查通过，未发现既有越狱进程", phase="device_check")
            self._persist(force=True)

            preflight = await self.preflight_provider.run(force=True)
            if not isinstance(preflight, dict):
                raise RunAbort("preflight_failed", "预检失败", "预检返回了无效结果。", retry_safe=True)
            preflight.setdefault("checked_at", self._now_iso())
            self.preflight = preflight
            self._first_preflight_done = True
            self._touch()
            failed = [c for c in preflight.get("checks", []) if isinstance(c, dict) and c.get("blocking", True) and not c.get("ok")]
            if not preflight.get("ready") or failed:
                summary = "；".join(f"{c.get('label', '检查项')}：{str(c.get('detail', ''))[:150]}" for c in failed[:3])
                raise RunAbort(
                    "preflight_failed", "前置条件未就绪",
                    summary or "预检未通过。",
                    "查看右侧“运行前检查”。确认远端已暂存 candidate E + B 与 autopilot，且本机 RSD、上游可达。未触发设备。",
                    retry_safe=True,
                )
            await self._emit("phase", "success", "前置条件通过 · 候选哈希、RSD 配置、远端载荷与 autopilot 已核对", phase="device_check")

            if self.session_provider is not None:
                try:
                    summaries = await asyncio.wait_for(self.session_provider.fetch_sessions(), 3.0)
                    if isinstance(summaries, list):
                        self._known_session_ids = {
                            s["id"] for s in summaries if isinstance(s, dict) and isinstance(s.get("id"), str)
                        }
                except Exception:
                    self._known_session_ids = set()

            async with self._sync_lock:
                # Baseline ring content is already in self._seen. Only probes
                # first observed after this boundary can belong to this run.
                self._interpreter = ProbeInterpreter()
                self._accept_probes = True

            self._set_phase("trigger", "running", "准备触发设备")
            self._persist(force=True)
            driver = self.driver_factory(run_id, self._run_dir, self._on_driver_event)
            self._driver = driver
            self.driver["running"] = True
            try:
                await driver.start()
            except DriverStartError as exc:
                raise RunAbort(exc.code, "触发准备失败", exc.message, exc.hint, retry_safe=exc.retry_safe) from exc
            except OSError as exc:
                raise RunAbort(
                    "driver_start_failed", "触发准备失败",
                    f"无法启动自动化：{type(exc).__name__}",
                    "检查本机 Python、中继与 RSD 驱动配置。未触发设备。", retry_safe=True,
                ) from exc
            self._set_phase("trigger", "running", self.phases["trigger"]["detail"] or "设备自动化已启动")
            self._persist(force=True)

            deadline = asyncio.get_running_loop().time() + self.settings.run_timeout
            while not self._terminal_event.is_set():
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    break
                try:
                    await asyncio.wait_for(self._terminal_event.wait(), timeout=min(remaining, 0.5))
                except asyncio.TimeoutError:
                    pass
            if not self._terminal_event.is_set():
                committed = self._trigger_committed
                raise RunAbort(
                    "run_timeout", "运行超时",
                    f"在 {int(self.settings.run_timeout)} 秒内没有取得最终的 jailbreakd 进程证据。",
                    "若导航已提交，内核状态可能已经改变：不要自动重试，先检查设备屏幕、探针与进程；仅在确认未进入利用链时才重启后端重新准备。",
                    retry_safe=not committed,
                )
        except RunAbort as exc:
            if self.status == "running":
                await self._fail_run(exc.code, exc.title, exc.message, exc.hint, exc.retry_safe)
        except asyncio.CancelledError:
            if self.status == "running":
                await self._fail_run(
                    "backend_stopping", "后端已停止", "运行中的任务被停止，不能据此判断设备状态。",
                    "人工检查设备屏幕与进程。不要自动重试。", retry_safe=False,
                )
            raise
        except Exception as exc:
            if self.status == "running":
                await self._fail_run(
                    "internal_error", "内部错误",
                    f"{type(exc).__name__}: {str(exc)[:220]}",
                    "查看本次运行的日志与 driver.stderr.log。若已开始触发，不要自动重试。",
                    retry_safe=not self._trigger_committed,
                )
        finally:
            self._accept_probes = False
            if self.status == "running":
                # Defensive fallback; every normal path above reaches a terminal state.
                await self._fail_run("run_ended_unknown", "运行意外结束", "未收到终态证据。", "人工检查设备。", False)
            # Flush pending native log/diagnostic fragments into the finished
            # run log. Hints are ignored because the run is already terminal.
            if self._interpreter is not None:
                for item in self._interpreter.flush():
                    await self._handle_translated(item)
            self._recording_run = False
            self.driver["running"] = False
            if driver is not None:
                try:
                    await driver.stop()
                except Exception:
                    pass
            self._driver = None
            self._persist(force=True)
            self._touch()
            if self._run_task is asyncio.current_task():
                self._run_task = None

    # -------------------------------- snapshot -------------------------------

    def _public_checks(self) -> tuple[str, str, str]:
        status = self.status
        error = (self.run or {}).get("error") or {}
        if status == "checking":
            return "正在检查", "正在读取设备状态与前置条件。", "检查中"
        if status == "idle":
            if not self.device.get("reachable"):
                return "等待设备连接", "尚未读取到设备进程。确认 RSD 地址、网络与配对状态后重试只读检查。", "准备"
            if self.preflight is not None and not self.preflight.get("ready"):
                failed = [c for c in self.preflight.get("checks", []) if isinstance(c, dict) and not c.get("ok")]
                detail = "前置条件未全部通过。" + ("最近一项：" + str(failed[0].get("label")) + "。") if failed else "前置条件未全部通过。"
                return "等待前置条件", detail + "点击按钮会给出具体原因，不会触发设备。", "准备"
            if self.preflight is None:
                return "正在检查", "正在核对此本机与远端前置条件。", "检查中"
            return "准备就绪", "设备在线且前置条件通过。确认授权后，一次点击启动完整流程。", "一键越狱"
        if status == "running":
            active = next((p for p in self.phases.values() if p["state"] == "running"), None)
            if active is None:
                return "越狱进行中", "等待下一阶段信号。", "正在越狱"
            pid = active["id"]
            if pid == "engine" and self.engine.get("position"):
                headline = f"Engine · {self.engine.get('task_zh')} ({self.engine.get('position')}/{self.engine.get('count')})"
            else:
                headline = {
                    "device_check": "正在检查设备",
                    "trigger": "正在触发设备",
                    "handoff": "Stage 1 / 2 / 3 推进中",
                    "engine": "Engine Task 5-12 推进中",
                    "reboot": "等待用户态重启",
                    "persistence": "正在确认持久性",
                }.get(pid, "越狱进行中")
            return headline, active.get("detail") or "等待真实设备信号。", "正在越狱"
        if status == "success":
            names = self._result_names((self.run or {}).get("result") or {})
            return "越狱完成", f"重启后的用户态中检测到 {names}。", "已越狱"
        if status == "jailbroken":
            if (self.run or {}).get("result"):
                names = self._result_names((self.run or {}).get("result") or {})
            else:
                names = self._describe_processes(self.device)
            return "已越狱", f"检测到 {names} 正在运行，本次不会重新触发。", "已越狱"
        if status == "error":
            return str(error.get("title") or "运行已中止"), str(error.get("message") or "没有取得成功证据。"), "重试越狱" if error.get("retry_safe") else "需人工处理"
        return "待机", "等待操作。", "一键越狱"

    @staticmethod
    def _result_names(result: dict[str, Any]) -> str:
        jbd, sileo = result.get("jailbreakd_pid"), result.get("sileo_pid")
        if jbd is not None and sileo is not None:
            return f"jailbreakd PID {jbd} 与 Sileo PID {sileo}"
        if jbd is not None:
            return f"jailbreakd PID {jbd}（未检测到 Sileo）"
        return "jailbreakd"

    def snapshot(self, events_after: int | None = None, *, include_events: bool = True) -> dict[str, Any]:
        now = self._now_iso()
        error = copy.deepcopy((self.run or {}).get("error"))
        retry_allowed = self.status == "idle" or (self.status == "error" and bool((error or {}).get("retry_safe")))
        can_run = bool(retry_allowed and self.status != "checking" and not self._stopping
                       and self._first_process_done and self._first_preflight_done)
        headline, detail, button_text = self._public_checks()
        if events_after is not None:
            events = [copy.deepcopy(e) for e in self.events if e["seq"] > events_after]
        else:
            events = [copy.deepcopy(e) for e in list(self.events)[-self.settings.max_events:]]
        run_copy = copy.deepcopy(self.run)
        result = {
            "ok": True,
            "version": __version__,
            "mode": "mock" if self.settings.mock else "real",
            "mode_label": "MOCK 模拟" if self.settings.mock else "实机模式",
            "revision": self._rev,
            "server_time": now,
            "state": self.status,
            "status_label": {
                "checking": "检查中", "idle": "待机", "running": "运行中",
                "success": "完成", "error": "需处理", "jailbroken": "已越狱",
            }.get(self.status, self.status),
            "headline": headline,
            "detail": detail,
            "button_text": button_text,
            "can_run": can_run,
            "retry_allowed": retry_allowed,
            "confirm_required": True,
            "elapsed_ms": self._elapsed_ms(now),
            "device": copy.deepcopy(self.device),
            "preflight": copy.deepcopy(self.preflight),
            "relay": copy.deepcopy(self.relay),
            "driver": copy.deepcopy(self.driver),
            "phases": [copy.deepcopy(self.phases[pid]) for pid, _, _ in PHASE_DEFS],
            "engine": copy.deepcopy(self.engine),
            "run": run_copy,
            "events": events if include_events else [],
            "event_count": self._event_total,
            "last_event_seq": self._event_seq,
            "privacy": {"bind": "localhost", "upstream_configured": bool(self.settings.upstream_url)},
        }
        return result
