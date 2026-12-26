from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import quote

from .processes import parse_rsd_addr

Emit = Callable[[dict[str, Any]], Awaitable[None]]
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


class DriverStartError(RuntimeError):
    def __init__(self, code: str, message: str, hint: str = "", retry_safe: bool = True) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint
        self.retry_safe = retry_safe


def build_device_url(settings: Any, run_id: str) -> str:
    unique = quote(f"oneclick-{run_id}", safe="")
    return f"{settings.device_entry}?v={unique}"


def build_rsd_command(settings: Any, run_id: str, url: str, stop_file: Path) -> list[str]:
    parse_rsd_addr(settings.rsd_addr)
    if not settings.driver_script or not Path(settings.driver_script).is_file():
        raise DriverStartError("driver_missing", "RSD 自动化驱动不存在", "检查 oneclick/rsd_driver.py 是否完整。")
    return [
        settings.python_exe, "-W", "ignore", str(settings.driver_script),
        "--rsd", settings.rsd_addr,
        "--url", url,
        "--stop-file", str(stop_file),
        "--max-seconds", str(settings.driver_timeout),
        "--keepalive-interval", str(settings.keepalive_interval),
        "--keepalive-x", str(settings.keepalive_x),
        "--keepalive-y", str(settings.keepalive_y),
        "--run-id", run_id,
    ]


async def _port_open(port: int) -> bool:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 0.4)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def _relay_health(port: int, timeout: float = 1.5) -> tuple[bool, str]:
    writer = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), timeout)
        writer.write(
            b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        )
        await writer.drain()
        data = await asyncio.wait_for(reader.read(8192), timeout)
        head, _, body = data.partition(b"\r\n\r\n")
        first = head.split(b"\r\n", 1)[0]
        status_ok = len(first.split()) >= 2 and first.split()[1] == b"200"
        compact = body.replace(b" ", b"")
        body_ok = b'"ok":true' in compact
        return bool(status_ok and body_ok), f"status_line={first.decode('ascii', 'replace')}"
    except Exception as exc:
        return False, type(exc).__name__
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class RelayManager:
    """Own only the relay process we start; never kill a pre-existing relay."""

    def __init__(self, settings: Any, run_dir: Path, emit: Emit) -> None:
        self.settings = settings
        self.run_dir = run_dir
        self.emit = emit
        self.proc: asyncio.subprocess.Process | None = None
        self.ready = False
        self.owned = False
        self._log_handle = None
        self._stopping = False

    async def start(self) -> None:
        s = self.settings
        if s.relay_mode == "disabled":
            self.ready = True
            await self.emit({"kind": "debug", "message": "本地中继已禁用，使用固定设备入口"})
            return
        preexisting = await _port_open(s.relay_port)
        if preexisting:
            healthy, how = await _relay_health(s.relay_port)
            if s.relay_mode == "external" and healthy:
                self.ready = True
                await self.emit({"kind": "info", "message": f"复用既有本地中继（:{s.relay_port}），不由本次运行回收"})
                return
            if s.relay_mode == "managed":
                raise DriverStartError(
                    "relay_port_in_use",
                    f"本地端口 :{s.relay_port} 已被占用。",
                    "为避免误杀其他进程，不会接管该监听。若它是你已启动的 Coruna 中继，请设 ONECLICK_RELAY_MODE=external；否则先确认占用者后更换端口。",
                )
            raise DriverStartError(
                "relay_unhealthy",
                f"既有中继 :{s.relay_port} 健康检查失败（{how}）。",
                "确认外部中继正在转发到正确的上游，或改用 managed 模式。",
            )
        if s.relay_mode == "external":
            raise DriverStartError(
                "relay_unreachable",
                f"外部模式未发现监听中的本地中继 :{s.relay_port}。",
                "先启动中继，或改用 ONECLICK_RELAY_MODE=managed。",
            )
        if not s.relay_script or not Path(s.relay_script).is_file():
            raise DriverStartError("relay_script_missing", "找不到 local_relay.py。", "检查 ONECLICK_RELAY_SCRIPT。")
        env = os.environ.copy()
        env["CORUNA_UPSTREAM"] = s.relay_upstream
        env["RELAY_BIND"] = s.relay_bind
        env["RELAY_PORT"] = str(s.relay_port)
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONWARNINGS"] = "ignore"
        log_path = self.run_dir / "relay.log"
        self._log_handle = log_path.open("ab", buffering=0)
        try:
            self.proc = await asyncio.create_subprocess_exec(
                s.python_exe, "-u", "-W", "ignore", str(s.relay_script),
                stdout=self._log_handle, stderr=asyncio.subprocess.STDOUT,
                env=env, creationflags=CREATE_NO_WINDOW,
            )
        except OSError as exc:
            self._close_log()
            raise DriverStartError("relay_spawn_failed", f"无法启动本地中继：{type(exc).__name__}") from exc
        self.owned = True
        deadline = asyncio.get_running_loop().time() + 12.0
        healthy = False
        while asyncio.get_running_loop().time() < deadline:
            if self.proc.returncode is not None:
                break
            healthy, _ = await _relay_health(s.relay_port, 1.0)
            if healthy:
                break
            await asyncio.sleep(0.2)
        if not healthy:
            await self.stop()
            raise DriverStartError(
                "relay_start_failed",
                "本地中继未通过健康检查。",
                "通常是上游 HTTPS 不可达，或设备入口端口配置不一致。查看本次运行的 relay.log；未触发设备。",
            )
        self.ready = True
        await self.emit({"kind": "info", "message": f"本地中继就绪 · 监听 :{s.relay_port} → 已验证上游"})

    def _close_log(self) -> None:
        if self._log_handle is not None:
            try:
                self._log_handle.close()
            except OSError:
                pass
            self._log_handle = None

    async def stop(self) -> None:
        self._stopping = True
        proc = self.proc
        if self.owned and proc is not None and proc.returncode is None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), 4.0)
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(proc.wait(), 3.0)
                except asyncio.TimeoutError:
                    pass
            except ProcessLookupError:
                pass
        self.proc = None
        self.ready = False
        self._close_log()


class RealDeviceDriver:
    def __init__(self, settings: Any, run_id: str, run_dir: Path, emit: Emit) -> None:
        self.settings = settings
        self.run_id = run_id
        self.run_dir = run_dir
        self.emit = emit
        self.relay: RelayManager | None = None
        self.proc: asyncio.subprocess.Process | None = None
        self._pump_task: asyncio.Task | None = None
        self._stderr_handle = None
        self._stop_file = run_dir / "driver.stop"
        self._stopping = False
        self._expected_exit = False

    def request_early_stop(self) -> None:
        """Ask the RSD process to close after native handoff, without killing
        the relay or touching the device again. Idempotent."""
        if self._stopping or self._expected_exit:
            return
        self._expected_exit = True
        try:
            self._stop_file.write_text("stop\n", encoding="ascii")
        except OSError:
            pass

    async def start(self) -> None:
        s = self.settings
        url = build_device_url(s, self.run_id)
        self.relay = RelayManager(s, self.run_dir, self.emit)
        try:
            await self.relay.start()
        except Exception:
            await self.relay.stop()
            self.relay = None
            raise
        cmd = build_rsd_command(s, self.run_id, url, self._stop_file)
        env = os.environ.copy()
        env["PYTHONWARNINGS"] = "ignore"
        env["PYTHONIOENCODING"] = "utf-8"
        self._stderr_handle = (self.run_dir / "driver.stderr.log").open("ab", buffering=0)
        try:
            self.proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=self._stderr_handle,
                env=env, creationflags=CREATE_NO_WINDOW,
            )
        except OSError as exc:
            await self._cleanup()
            raise DriverStartError("driver_spawn_failed", f"无法启动 RSD 自动化驱动：{type(exc).__name__}") from exc
        self._pump_task = asyncio.create_task(self._pump())

    async def _pump(self) -> None:
        proc = self.proc
        if proc is None or proc.stdout is None:
            return
        try:
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                text = line.decode("utf-8", "replace").strip()
                if not text:
                    continue
                try:
                    event = json.loads(text)
                except ValueError:
                    continue
                if isinstance(event, dict):
                    await self.emit(event)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if not self._stopping:
                await self.emit({"kind": "fatal", "error": f"driver pump failed: {type(exc).__name__}"})
        finally:
            rc = None
            try:
                if proc.returncode is None:
                    rc = await asyncio.wait_for(proc.wait(), 2.0)
                else:
                    rc = proc.returncode
            except Exception:
                pass
            if not self._stopping and not self._expected_exit:
                await self.emit({"kind": "driver_exit", "returncode": rc})

    async def stop(self) -> None:
        self._stopping = True
        try:
            self._stop_file.write_text("stop\n", encoding="ascii")
        except OSError:
            pass
        proc = self.proc
        if proc is not None and proc.returncode is None:
            try:
                await asyncio.wait_for(proc.wait(), 3.0)
            except asyncio.TimeoutError:
                try:
                    proc.terminate()
                    await asyncio.wait_for(proc.wait(), 3.0)
                except asyncio.TimeoutError:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                    try:
                        await asyncio.wait_for(proc.wait(), 2.0)
                    except asyncio.TimeoutError:
                        pass
                except ProcessLookupError:
                    pass
        pump = self._pump_task
        if pump is not None and not pump.done():
            try:
                await asyncio.wait_for(asyncio.shield(pump), 2.0)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                pump.cancel()
                try:
                    await pump
                except BaseException:
                    pass
        self._pump_task = None
        self.proc = None
        await self._cleanup()
        try:
            self._stop_file.unlink(missing_ok=True)
        except OSError:
            pass

    async def _cleanup(self) -> None:
        if self.relay is not None:
            relay, self.relay = self.relay, None
            try:
                await relay.stop()
            except Exception:
                pass
        if self._stderr_handle is not None:
            try:
                self._stderr_handle.close()
            except OSError:
                pass
            self._stderr_handle = None
