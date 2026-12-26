from __future__ import annotations

import asyncio
import collections
import hashlib
import json
import shutil
import socket
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import patch

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

PROJECT = Path(__file__).resolve().parent.parent
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from oneclick.config import mock_settings, parse_settings  # noqa: E402
from oneclick.driver import RealDeviceDriver, RelayManager, build_device_url  # noqa: E402
from oneclick.engine import ApiError, Orchestrator  # noqa: E402
from oneclick.mock import MockDeviceDriver, MockScenario  # noqa: E402
from oneclick.preflight import LivePreflight, MockPreflight  # noqa: E402
from oneclick.probes import ProbeInterpreter, decode_update, probe_fingerprint  # noqa: E402
from oneclick.processes import detect_jailbroken, extract_json_document, parse_processes  # noqa: E402
from server import create_app  # noqa: E402


def pack_chunk(code: int, raw: bytes, *, pid: int = 434, uid: int = 0) -> dict[str, Any]:
    raw = raw.ljust(24, b"\x00")[:24]
    w0, w1, w2 = (int.from_bytes(raw[i:i + 8], "little") for i in (0, 8, 16))
    return {"received_at": "test", "remote": "test", "data": {
        "probe": "relaxin-loader-raw", "stage": "L1", "code": code,
        "choma_ft": w0, "xpf_dec": w1, "arena": w2, "pid": pid, "uid": uid,
    }}


class ProbeTests(unittest.TestCase):
    def test_update_decode_verified_values(self) -> None:
        decoded = decode_update(0x50000000C, 0x400000000)
        self.assertEqual((decoded["position"], decoded["count"], decoded["stage"], decoded["status"]), (5, 12, 4, 0))
        self.assertEqual(decoded["task"], "PrivilegeEscalation")
        done = decode_update((4 << 32) | 12, (3 << 32) | 1)
        self.assertEqual(done["status_text"], "成功")
        self.assertEqual(done["position"], 4)

    def test_outer_heartbeat_adopt_messages(self) -> None:
        interp = ProbeInterpreter()
        outer = interp.feed({"data": {"code": 0, "choma_ft": 1, "xpf_dec": 2, "arena": 3, "pid": 434, "uid": 501}})
        self.assertEqual(outer[0]["kind"], "outer")
        self.assertEqual(outer[0]["hints"]["outer"]["pid"], 434)
        hb = interp.feed({"data": {"code": 900, "choma_ft": 1, "xpf_dec": 1, "arena": 0, "pid": 434, "uid": 0}})
        self.assertTrue(hb[0]["hints"]["heartbeat"]["detect"])
        self.assertTrue(hb[0]["hints"]["heartbeat"]["available"])
        a = interp.feed({"data": {"code": 3151, "choma_ft": 0, "xpf_dec": 0, "arena": 123, "pid": 434, "uid": 0}})
        self.assertEqual(a[0]["level"], "success")
        self.assertTrue(a[0]["hints"]["adopt"]["ok"])
        b = interp.feed({"data": {"code": 3152, "choma_ft": 27, "xpf_dec": 0, "arena": 0, "pid": 434, "uid": 0}})
        self.assertEqual(b[0]["level"], "success")
        bad = interp.feed({"data": {"code": 3152, "choma_ft": 27, "xpf_dec": 5, "arena": 1, "pid": 434, "uid": 0}})
        self.assertEqual(bad[0]["level"], "error")
        self.assertFalse(bad[0]["hints"]["adopt"]["ok"])

    def test_native_log_chunks_reassemble_and_flush(self) -> None:
        interp = ProbeInterpreter()
        text = b"privilege escalation complete bootstrap_identity_active=true"
        events: list[dict[str, Any]] = []
        for idx, start in enumerate(range(0, len(text), 24)):
            events.extend(interp.feed(pack_chunk(2000 + idx, text[start:start + 24])))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["message"], text.decode())
        self.assertEqual(events[0]["hints"]["milestone"], 5)
        # A new code 2000 flushes a previous full-length pending line.
        chunk = b"x" * 24
        self.assertEqual(interp.feed(pack_chunk(2000, chunk)), [])
        flushed = interp.feed(pack_chunk(2000, b"next short"))
        self.assertEqual(len(flushed), 2)
        self.assertEqual(flushed[0]["message"], "x" * 24)
        self.assertEqual(flushed[1]["message"], "next short")
        final = interp.flush()
        self.assertEqual(final, [])

    def test_diag_log_chunks_and_error_chunks(self) -> None:
        interp = ProbeInterpreter()
        raw = b"diag line one\ndiag line two\nend\n"
        out: list[dict[str, Any]] = []
        for idx, start in enumerate(range(0, len(raw), 24)):
            out.extend(interp.feed(pack_chunk(1200 + idx, raw[start:start + 24])))
        self.assertEqual([e["message"] for e in out], ["[diag] diag line one", "[diag] diag line two", "[diag] end"])
        self.assertTrue(all(e["visibility"] == "all" for e in out))
        interp.feed(pack_chunk(903, b"launchd handoff failed"))
        err = interp.flush()
        self.assertEqual(err[0]["kind"], "engine_error_text")
        self.assertIn("launchd handoff failed", err[0]["message"])


class ProcessTests(unittest.TestCase):
    def test_parse_and_detect(self) -> None:
        payload = {
            "1": {"ProcessName": "launchd"},
            "611": {"ProcessName": "jailbreakd"},
            "830": {"ProcessName": "Sileo"},
        }
        procs = parse_processes(payload)
        det = detect_jailbroken(procs)
        self.assertTrue(det["jailbroken"])
        self.assertEqual(det["criterion"], "jailbreakd+sileo")
        self.assertEqual((det["jailbreakd_pid"], det["sileo_pid"]), (611, 830))
        only_sileo = detect_jailbroken([{"pid": 830, "name": "Sileo"}])
        self.assertFalse(only_sileo["jailbroken"])
        self.assertEqual(only_sileo["criterion"], "sileo_only")
        listed = parse_processes([{"pid": 7, "name": "/usr/libexec/jailbreakd"}])
        self.assertTrue(detect_jailbroken(listed)["jailbroken"])
        noisy = 'WARNING something\n[{"pid": 1, "name": "launchd"}]\n'
        self.assertEqual(parse_processes(extract_json_document(noisy))[0]["name"], "launchd")


class ConfigTests(unittest.TestCase):
    def test_mock_requires_explicit_env_or_flag(self) -> None:
        with patch.dict("os.environ", {}, clear=True):
            self.assertFalse(parse_settings(["--port", "9999"]).mock)
        with patch.dict("os.environ", {"ONECLICK_MOCK": "0"}, clear=True):
            self.assertFalse(parse_settings(["--port", "9999"]).mock)
        with patch.dict("os.environ", {"ONECLICK_MOCK": "1"}, clear=True):
            self.assertTrue(parse_settings(["--port", "9999"]).mock)
            self.assertFalse(parse_settings(["--port", "9999", "--real"]).mock)
        with patch.dict("os.environ", {}, clear=True):
            self.assertTrue(parse_settings(["--mock"]).mock)


class RelayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="oneclick-relay-"))
        self.upstream_port = self._free_port()
        self.relay_port = self._free_port()
        app = web.Application()

        async def upstream_health(request: web.Request) -> web.Response:
            return web.json_response({"ok": True, "service": "relay-test-upstream"})

        app.router.add_get("/api/health", upstream_health)
        self.upstream = web.AppRunner(app)
        await self.upstream.setup()
        self.upstream_site = web.TCPSite(self.upstream, "127.0.0.1", self.upstream_port)
        await self.upstream_site.start()
        self.events: list[dict[str, Any]] = []

    async def asyncTearDown(self) -> None:
        await self.upstream.cleanup()
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def _free_port() -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        return port

    async def _emit(self, event: dict[str, Any]) -> None:
        self.events.append(event)

    async def test_managed_relay_forwards_and_is_reclaimed(self) -> None:
        settings = mock_settings(
            state_dir=self.tmp, mock=False, relay_mode="managed", relay_bind="127.0.0.1",
            relay_port=self.relay_port, relay_upstream=f"http://127.0.0.1:{self.upstream_port}",
            upstream_url=f"http://127.0.0.1:{self.upstream_port}",
            relay_script=PROJECT.parent / "local_relay.py", python_exe=sys.executable,
        )
        manager = RelayManager(settings, self.tmp, self._emit)
        await manager.start()
        self.assertTrue(manager.ready)
        self.assertTrue(manager.owned)
        self.assertIsNotNone(manager.proc)
        self.assertIsNone(manager.proc.returncode)
        reader, writer = await asyncio.open_connection("127.0.0.1", self.relay_port)
        writer.write(b"GET /api/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(), 3)
        writer.close()
        await writer.wait_closed()
        self.assertIn(b"relay-test-upstream", data)
        proc = manager.proc
        await manager.stop()
        self.assertIsNone(manager.proc)
        self.assertFalse(manager.ready)
        self.assertIsNotNone(proc.returncode)
        for _ in range(20):
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", self.relay_port), 0.2)
                writer.close()
                await asyncio.sleep(0.05)
            except OSError:
                break
        else:
            self.fail("managed relay port still accepted connections after stop")
        self.assertTrue(any("本地中继" in e.get("message", "") for e in self.events))

    async def test_external_relay_is_not_owned_or_killed(self) -> None:
        settings = mock_settings(
            state_dir=self.tmp, mock=False, relay_mode="external", relay_port=self.upstream_port,
            upstream_url=f"http://127.0.0.1:{self.upstream_port}",
        )
        manager = RelayManager(settings, self.tmp, self._emit)
        await manager.start()
        self.assertTrue(manager.ready)
        self.assertFalse(manager.owned)
        self.assertIsNone(manager.proc)
        await manager.stop()
        # The pre-existing test upstream must still be alive.
        reader, writer = await asyncio.open_connection("127.0.0.1", self.upstream_port)
        writer.close()
        await writer.wait_closed()

    async def test_real_driver_supervisor_stops_helper_early_and_keeps_relay_until_end(self) -> None:
        fake = self.tmp / "fake_rsd_helper.py"
        fake.write_text("\n".join([
            "import json, os, sys, time",
            "args = sys.argv",
            "stop = args[args.index('--stop-file') + 1]",
            "def emit(kind): print(json.dumps({'kind': kind}), flush=True)",
            "emit('connecting'); emit('connected'); emit('navigating')",
            "time.sleep(0.05); emit('navigated')",
            "deadline = time.time() + 10",
            "while not os.path.exists(stop) and time.time() < deadline: time.sleep(0.02)",
            "emit('stopped'); emit('closed')",
        ]), encoding="utf-8")
        settings = mock_settings(
            state_dir=self.tmp, mock=False, relay_mode="managed", relay_bind="127.0.0.1",
            relay_port=self.relay_port, relay_upstream=f"http://127.0.0.1:{self.upstream_port}",
            upstream_url=f"http://127.0.0.1:{self.upstream_port}",
            relay_script=PROJECT.parent / "local_relay.py", python_exe=sys.executable,
            driver_script=fake, rsd_addr="127.0.0.1:1", driver_timeout=15.0,
        )
        driver = RealDeviceDriver(settings, "oc-supervisor-test", self.tmp, self._emit)
        await driver.start()
        try:
            for _ in range(200):
                if any(e.get("kind") == "navigated" for e in self.events):
                    break
                await asyncio.sleep(0.01)
            self.assertTrue(any(e.get("kind") == "navigated" for e in self.events))
            self.assertIsNotNone(driver.relay)
            self.assertTrue(driver.relay.ready)
            self.assertIsNotNone(driver.relay.proc)
            proc = driver.proc
            self.assertIsNotNone(proc)
            driver.request_early_stop()
            for _ in range(200):
                if proc.returncode is not None:
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(proc.returncode, 0)
            await asyncio.sleep(0.05)
            self.assertTrue(any(e.get("kind") == "stopped" for e in self.events))
            self.assertFalse(any(e.get("kind") == "driver_exit" for e in self.events))
            # The helper closed, but the managed relay remains for the Engine.
            self.assertTrue(driver.relay.ready)
            self.assertIsNone(driver.relay.proc.returncode)
        finally:
            await driver.stop()
        self.assertIsNone(driver.relay)
        self.assertFalse(any(e.get("kind") == "driver_exit" for e in self.events))
        # Relay is reclaimed by final stop.
        for _ in range(20):
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", self.relay_port), 0.2)
                writer.close()
                await asyncio.sleep(0.05)
            except OSError:
                break
        else:
            self.fail("real driver stop did not reclaim the managed relay")

    def test_device_url_and_candidate_hashes(self) -> None:
        settings = mock_settings(state_dir=self.tmp)
        self.assertEqual(build_device_url(settings, "oc-demo-abc"), "http://192.0.2.10:8080/?v=oneclick-oc-demo-abc")


class FlakyPreflight:
    def __init__(self) -> None:
        self.fail_next = False
        self.delegate = MockPreflight()

    async def run(self, force: bool = False) -> dict[str, Any]:
        if self.fail_next:
            self.fail_next = False
            return {"ready": False, "mode": "mock", "checked_at": "2026-01-01T00:00:00.000Z", "checks": [
                {"id": "injected_failure", "label": "模拟预检失败", "ok": False, "detail": "测试注入的准备错误", "blocking": True},
            ]}
        return await self.delegate.run(force)


class MockOrchestratorCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="oneclick-test-"))
        self.settings = mock_settings(
            state_dir=self.tmp, mock_speed=0.05, poll_interval=0.002, process_interval=0.003,
            session_interval=0.003, run_timeout=6.0, driver_timeout=6.0,
        )
        self.orch: Orchestrator | None = None
        self.drivers: list[MockDeviceDriver] = []

    async def asyncTearDown(self) -> None:
        if self.orch is not None:
            await self.orch.shutdown()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make_orch(self, scenario: MockScenario | None = None, preflight: Any = None) -> Orchestrator:
        scenario = scenario or MockScenario(self.settings.mock_speed)
        drivers = self.drivers

        def factory(run_id: str, run_dir: Any, emit: Any) -> MockDeviceDriver:
            driver = MockDeviceDriver(scenario, emit)
            drivers.append(driver)
            return driver

        self.orch = Orchestrator(
            self.settings, probe_provider=scenario, process_provider=scenario,
            preflight=preflight or MockPreflight(), driver_factory=factory,
            session_provider=scenario,
        )
        return self.orch

    async def start_ready(self) -> Orchestrator:
        assert self.orch is not None
        await self.orch.start()
        await self.orch.wait_initialized(2.0)
        return self.orch

    async def wait_terminal(self, timeout: float = 8.0) -> dict[str, Any]:
        assert self.orch is not None
        reached = await self.orch.wait_for(lambda: self.orch.status not in ("running", "checking"), timeout)
        self.assertTrue(reached, f"orchestrator stuck in {self.orch.status}")
        return self.orch.snapshot()

    async def test_mock_full_success_persistence_and_no_rerun(self) -> None:
        scenario = MockScenario(self.settings.mock_speed)
        orch = self.make_orch(scenario)
        await self.start_ready()
        initial = orch.snapshot()
        self.assertEqual(initial["state"], "idle")
        self.assertTrue(initial["can_run"])
        self.assertTrue(initial["preflight"]["ready"])
        with self.assertRaises(ApiError) as caught:
            await orch.start_run(False)
        self.assertEqual(caught.exception.code, "confirm_required")
        self.assertEqual(scenario.driver_starts, 0)

        accepted = await orch.start_run(True)
        self.assertTrue(accepted["accepted"])
        final = await self.wait_terminal()
        self.assertEqual(final["state"], "success")
        self.assertEqual(final["headline"], "越狱完成")
        self.assertEqual([p["state"] for p in final["phases"]], ["passed"] * 6)
        self.assertEqual(final["run"]["result"]["criterion"], "jailbreakd+sileo")
        self.assertEqual(final["run"]["result"]["source"], "mock")
        self.assertEqual(final["device"]["jailbreakd_pid"], 611)
        self.assertEqual(final["device"]["sileo_pid"], 830)
        self.assertEqual(final["engine"]["position"], 12)
        self.assertTrue(final["engine"]["completed"])
        kinds = {e["kind"] for e in final["events"]}
        for required in ("outer", "adopt", "update", "native_log", "page", "verify", "diag_log"):
            self.assertIn(required, kinds)
        self.assertFalse(any(e["level"] == "error" for e in final["events"]))
        messages = "\n".join(e["message"] for e in final["events"])
        self.assertIn("提权 helper 完成", messages)
        self.assertIn("持久性验收通过 · jailbreakd PID 611 · Sileo PID 830", messages)
        self.assertEqual(scenario.driver_starts, 1)
        self.assertEqual(scenario.early_stops, 1)

        run_dir = tmp_run_dir = orch._run_dir
        self.assertTrue((tmp_run_dir / "run.json").is_file())
        self.assertTrue((tmp_run_dir / "events.jsonl").is_file())
        self.assertTrue((tmp_run_dir / "snapshots.jsonl").is_file())
        persisted = [json.loads(line) for line in (run_dir / "probes.jsonl").read_text(encoding="utf-8").splitlines()]
        codes = collections.Counter(item["entry"]["data"]["code"] for item in persisted)
        self.assertGreater(len(persisted), 100)
        for code in (0, 900, 901, 3150, 3151, 3152):
            self.assertGreaterEqual(codes[code], 1, f"missing durable code {code}")
        self.assertEqual(len({item["fingerprint"] for item in persisted}), len(persisted))
        self.assertEqual(len(persisted), len(scenario._events))
        # The mocked upstream ring truly evicted the early structured probes.
        ring = await scenario.fetch_probes()
        self.assertEqual(len(ring), 100)
        ring_codes = {item["data"]["code"] for item in ring}
        self.assertNotIn(0, ring_codes)
        self.assertNotIn(3150, ring_codes)
        snapshots = (run_dir / "snapshots.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertGreater(len(snapshots), 1)
        disk = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        self.assertEqual(disk["status"], "success")

        # Repeated dedup polls are no-ops for durable evidence.
        before = len(persisted)
        self.assertEqual(await orch.sync_probes_once(), 0)
        after = len((run_dir / "probes.jsonl").read_text(encoding="utf-8").splitlines())
        self.assertEqual(after, before)
        again = await orch.start_run(True)
        self.assertFalse(again["accepted"])
        self.assertEqual(again["reason"], "already_jailbroken")
        self.assertEqual(again["run_id"], accepted["run_id"])
        self.assertEqual(scenario.driver_starts, 1)
        self.assertEqual(orch.status, "success")

    async def test_single_flight_concurrent_requests(self) -> None:
        scenario = MockScenario(self.settings.mock_speed)
        orch = self.make_orch(scenario)
        await self.start_ready()
        results = await asyncio.gather(orch.start_run(True), orch.start_run(True), orch.start_run(True))
        self.assertEqual(sum(1 for item in results if item["accepted"]), 1)
        self.assertEqual(len({item["run_id"] for item in results}), 1)
        self.assertEqual(sum(1 for item in results if item.get("reason") == "already_running"), 2)
        final = await self.wait_terminal()
        self.assertEqual(final["state"], "success")
        self.assertEqual(scenario.driver_starts, 1)
        self.assertEqual(len(self.drivers), 1)

    async def test_already_jailbroken_is_not_triggered(self) -> None:
        scenario = MockScenario(self.settings.mock_speed, initial_jailbroken=True)
        orch = self.make_orch(scenario)
        await self.start_ready()
        got = await orch.wait_for(lambda: orch.status == "jailbroken", 2.0)
        self.assertTrue(got)
        snap = orch.snapshot()
        self.assertEqual(snap["headline"], "已越狱")
        self.assertIn("不会重新触发", snap["detail"])
        self.assertEqual(snap["device"]["jailbreakd_pid"], 611)
        result = await orch.start_run(True)
        self.assertFalse(result["accepted"])
        self.assertEqual(result["reason"], "already_jailbroken")
        self.assertEqual(scenario.driver_starts, 0)
        self.assertEqual(scenario.trigger_count, 0)
        self.assertEqual(len(self.drivers), 0)
        self.assertEqual(orch.status, "jailbroken")

    async def test_safe_prepare_error_waits_for_manual_retry(self) -> None:
        scenario = MockScenario(self.settings.mock_speed)
        preflight = FlakyPreflight()
        orch = self.make_orch(scenario, preflight)
        await self.start_ready()
        preflight.fail_next = True
        first = await orch.start_run(True)
        self.assertTrue(first["accepted"])
        snap = await self.wait_terminal()
        self.assertEqual(snap["state"], "error")
        self.assertEqual(snap["run"]["error"]["code"], "preflight_failed")
        self.assertTrue(snap["run"]["error"]["retry_safe"])
        self.assertTrue(snap["retry_allowed"])
        self.assertIn("未触发设备", snap["run"]["error"]["hint"])
        self.assertEqual(self.drivers, [])
        self.assertEqual(scenario.driver_starts, 0)
        self.assertEqual(snap["phases"][1]["state"], "pending")
        # No automatic retry while the operator does nothing.
        await asyncio.sleep(0.08)
        self.assertEqual(orch.status, "error")
        self.assertEqual(scenario.driver_starts, 0)
        self.assertEqual(len(list((self.tmp / "runs").iterdir())), 1)
        second = await orch.start_run(True)
        self.assertTrue(second["accepted"])
        self.assertNotEqual(second["run_id"], first["run_id"])
        final = await self.wait_terminal()
        self.assertEqual(final["state"], "success")
        self.assertEqual(scenario.driver_starts, 1)

    async def test_unsafe_engine_error_locks_retry(self) -> None:
        scenario = MockScenario(self.settings.mock_speed, fail_engine=True)
        orch = self.make_orch(scenario)
        await self.start_ready()
        accepted = await orch.start_run(True)
        self.assertTrue(accepted["accepted"])
        snap = await self.wait_terminal()
        self.assertEqual(snap["state"], "error")
        self.assertEqual(snap["run"]["error"]["code"], "engine_error")
        self.assertFalse(snap["run"]["error"]["retry_safe"])
        self.assertFalse(snap["retry_allowed"])
        self.assertTrue(snap["run"]["triggered_at"])
        self.assertEqual(snap["phases"][3]["state"], "failed")
        with self.assertRaises(ApiError) as caught:
            await orch.start_run(True)
        self.assertEqual(caught.exception.status, 409)
        self.assertEqual(caught.exception.code, "retry_not_allowed")
        await asyncio.sleep(0.08)
        self.assertEqual(orch.status, "error")
        self.assertEqual(scenario.driver_starts, 1)
        self.assertEqual(len(self.drivers), 1)
        self.assertEqual(len(list((self.tmp / "runs").iterdir())), 1)

    async def test_offline_real_preflight_local_hashes_without_network(self) -> None:
        # The public repository intentionally ships no third-party/private binaries.
        # Use temporary stand-ins to exercise the digest checks without network.
        artifact_dir = self.tmp / "preflight-artifacts"
        artifact_dir.mkdir(exist_ok=True)
        outer = artifact_dir / "outer.dylib"
        engine = artifact_dir / "engine.dylib"
        libjailbreak = artifact_dir / "libjailbreak.dylib"
        outer.write_bytes(b"synthetic outer for preflight test")
        engine.write_bytes(b"synthetic engine for preflight test")
        libjailbreak.write_bytes(b"synthetic libjailbreak for preflight test")
        settings = replace(
            self.settings, mock=False, rsd_addr="",
            outer_candidate=outer,
            engine_candidate=engine,
            libjailbreak_baseline=libjailbreak,
            expected_outer_sha256=hashlib.sha256(outer.read_bytes()).hexdigest(),
            expected_engine_sha256=hashlib.sha256(engine.read_bytes()).hexdigest(),
            expected_libjailbreak_sha256=hashlib.sha256(libjailbreak.read_bytes()).hexdigest(),
        )
        checks = {c["id"]: c for c in await LivePreflight(settings).local_checks()}
        self.assertTrue(checks["artifact_outer"]["ok"])
        self.assertTrue(checks["artifact_engine"]["ok"])
        self.assertTrue(checks["artifact_libjailbreak"]["ok"])
        self.assertFalse(checks["rsd_config"]["ok"])
        self.assertTrue(checks["automation"]["ok"])


class HttpTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="oneclick-http-"))
        self.settings = mock_settings(
            state_dir=self.tmp, mock_speed=0.05, poll_interval=0.002, process_interval=0.003,
            session_interval=0.003, run_timeout=8.0,
        )
        self.orch = Orchestrator.build(self.settings)
        self.app = create_app(self.settings, self.orch)
        self.client = TestClient(TestServer(self.app))
        await self.client.start_server()
        await self.orch.wait_initialized(2.0)

    async def asyncTearDown(self) -> None:
        await self.client.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def test_static_security_and_state(self) -> None:
        response = await self.client.get("/")
        self.assertEqual(response.status, 200)
        html = await response.text()
        self.assertIn("Coruna Jailbreak", html)
        self.assertIn("一键越狱", html)
        self.assertNotIn("\u2014", html)
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        self.assertIn("no-store", response.headers["Cache-Control"])
        css = await self.client.get("/static/styles.css")
        self.assertEqual(css.status, 200)
        text = await css.text()
        self.assertIn("--accent: #ffb657", text)
        self.assertNotIn("\u2014", text)
        js = await self.client.get("/static/app.js")
        self.assertEqual(js.status, 200)
        self.assertIn("EventSource", await js.text())
        missing = await self.client.get("/static/../server.py")
        self.assertEqual(missing.status, 404)
        favicon = await self.client.get("/favicon.ico")
        self.assertEqual(favicon.status, 204)
        health = await (await self.client.get("/api/health")).json()
        self.assertTrue(health["ok"])
        self.assertEqual(health["mode"], "mock")
        state = await (await self.client.get("/api/state")).json()
        self.assertTrue(state["ok"])
        self.assertEqual(state["state"], "idle")
        self.assertEqual(len(state["phases"]), 6)
        self.assertEqual(state["phases"][0]["label"], "设备检查")
        self.assertEqual(state["mode"], "mock")

    async def test_http_run_single_flight_and_success(self) -> None:
        bad = await self.client.post("/api/run", json={})
        self.assertEqual(bad.status, 400)
        self.assertEqual((await bad.json())["error"]["code"], "confirm_required")
        first, second = await asyncio.gather(
            self.client.post("/api/run", json={"confirm": True}),
            self.client.post("/api/run", json={"confirm": True}),
        )
        bodies = [await first.json(), await second.json()]
        self.assertEqual(sorted([first.status, second.status]), [200, 202])
        self.assertEqual(sum(1 for b in bodies if b["accepted"]), 1)
        self.assertEqual(len({b["run_id"] for b in bodies}), 1)
        stopped = await self.orch.wait_for(lambda: self.orch.status != "running", 8.0)
        self.assertTrue(stopped)
        state = await (await self.client.get("/api/state")).json()
        self.assertEqual(state["state"], "success")
        self.assertEqual(state["run"]["result"]["criterion"], "jailbreakd+sileo")
        self.assertEqual(state["engine"]["position"], 12)
        third = await self.client.post("/api/run", json={"confirm": True})
        self.assertEqual(third.status, 200)
        body = await third.json()
        self.assertFalse(body["accepted"])
        self.assertEqual(body["reason"], "already_jailbroken")
        self.assertEqual(body["run_id"], bodies[0]["run_id"])
        # Do not run background loops through teardown before asserting one run.
        self.assertEqual(len(list((self.tmp / "runs").iterdir())), 1)

    async def test_sse_initial_snapshot(self) -> None:
        response = await self.client.get("/api/events")
        self.assertEqual(response.status, 200)
        self.assertIn("text/event-stream", response.headers["Content-Type"])
        try:
            block = await asyncio.wait_for(response.content.readuntil(b"\n\n"), 3.0)
            line = block.decode("utf-8").strip()
            self.assertTrue(line.startswith("data: "))
            payload = json.loads(line[6:])
            self.assertEqual(payload["type"], "state")
            self.assertTrue(payload["reset"])
            self.assertEqual(payload["state"]["state"], "idle")
            self.assertEqual(payload["state"]["mode"], "mock")
        finally:
            response.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
