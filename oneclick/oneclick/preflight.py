from __future__ import annotations

import asyncio
import hashlib
import re
import shutil
from pathlib import Path
from typing import Any

import aiohttp

from .processes import ProcessProviderError, parse_rsd_addr
from .store import utc_now


def _check(check_id: str, label: str, ok: bool, detail: str, blocking: bool = True) -> dict[str, Any]:
    return {"id": check_id, "label": label, "ok": bool(ok), "detail": detail, "blocking": blocking}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _exists_executable(value: str) -> bool:
    path = Path(value)
    if path.is_file():
        return True
    return shutil.which(value) is not None


async def _file_digest(path: Path) -> str:
    return await asyncio.to_thread(_sha256_file, path)


class MockPreflight:
    async def run(self, force: bool = False) -> dict[str, Any]:
        return {
            "ready": True,
            "mode": "mock",
            "checked_at": utc_now(),
            "checks": [
                _check("mock_mode", "模拟模式", True, "ONECLICK_MOCK=1 · 不访问真实设备与上游"),
                _check("mock_candidates", "候选组合", True, "模拟 candidate E outer + candidate B Engine"),
                _check("mock_autopilot", "自动触发", True, "模拟 autopilot 选择 full、授权并点击运行"),
            ],
        }


class LivePreflight:
    """Read-only readiness checks. Never uploads, deploys, or starts a run."""

    def __init__(self, settings: Any, session: aiohttp.ClientSession | None = None) -> None:
        self.settings = settings
        self.session = session
        self._owns_session = False

    async def _get(self, path_or_url: str, timeout: float) -> tuple[int, bytes, str]:
        url = path_or_url if path_or_url.startswith("http") else self.settings.upstream_url + path_or_url
        timeout_cfg = aiohttp.ClientTimeout(total=timeout)
        if self.session is None:
            self.session = aiohttp.ClientSession(timeout=timeout_cfg)
            self._owns_session = True
        async with self.session.get(url, timeout=timeout_cfg, allow_redirects=True) as response:
            body = await response.read()
            return response.status, body, response.headers.get("Content-Type", "")

    async def local_checks(self) -> list[dict[str, Any]]:
        s = self.settings
        checks: list[dict[str, Any]] = []
        try:
            parse_rsd_addr(s.rsd_addr)
            checks.append(_check("rsd_config", "RSD 地址", True, "ONECLICK_RSD_ADDR 已配置"))
        except ProcessProviderError as exc:
            checks.append(_check(
                "rsd_config", "RSD 地址", False,
                "缺少有效的 ONECLICK_RSD_ADDR（HOST:PORT）；请从本机私有配置注入，不要写入公开文件。",
            ))

        artifacts = [
            ("outer", "candidate E outer", s.outer_candidate, s.expected_outer_sha256),
            ("engine", "candidate B Engine", s.engine_candidate, s.expected_engine_sha256),
            ("libjailbreak", "基线 libjailbreak 备份", s.libjailbreak_baseline, s.expected_libjailbreak_sha256),
        ]
        for key, label, path, expected in artifacts:
            if not path or not Path(path).is_file():
                checks.append(_check("artifact_" + key, label, False, f"本地文件不存在：{label}。请检查 ONECLICK_*_CANDIDATE 配置。"))
                continue
            actual = await _file_digest(Path(path))
            ok = actual == expected
            checks.append(_check(
                "artifact_" + key, label, ok,
                ("SHA-256 校验通过 · " + actual[:12]) if ok
                else f"SHA-256 不匹配（实际 {actual[:12]}）。拒绝使用未验证的本地二进制。",
            ))

        missing: list[str] = []
        if not _exists_executable(s.python_exe):
            missing.append("Python 可执行文件")
        if not s.driver_script or not Path(s.driver_script).is_file():
            missing.append("oneclick/rsd_driver.py")
        if not s.pymd_wrapper or not Path(s.pymd_wrapper).is_file():
            missing.append("tools/pymd_userspace.py")
        if s.relay_mode == "managed" and (not s.relay_script or not Path(s.relay_script).is_file()):
            missing.append("local_relay.py")
        checks.append(_check(
            "automation", "本机自动化", not missing,
            "RSD 驱动、pymobiledevice3 包装器与 Python 就绪" if not missing
            else "缺少：" + "、".join(missing),
        ))
        if s.relay_mode == "disabled":
            relay_detail = f"中继已禁用；设备入口固定为 {s.device_entry}，需自行保证可达上游"
            relay_ok = True
        elif s.relay_mode == "external":
            relay_detail = f"外部模式；将只检查本机 :{s.relay_port} 的既有中继，不会启动或终止它"
            relay_ok = True
        else:
            relay_detail = f"托管模式；运行按钮会启动 {Path(s.relay_script).name} 并在结束或出错时回收"
            relay_ok = bool(s.relay_script and Path(s.relay_script).is_file())
        checks.append(_check("relay", "本地中继", relay_ok, relay_detail))
        return checks

    async def remote_checks(self) -> list[dict[str, Any]]:
        s = self.settings
        checks: list[dict[str, Any]] = []
        # 1. API health
        upstream_ok = False
        try:
            status, body, _ = await self._get("/api/health", s.upstream_timeout)
            import json
            payload = json.loads(body.decode("utf-8", "replace"))
            upstream_ok = status == 200 and bool(payload.get("ok"))
            checks.append(_check(
                "upstream_api", "上游探针 API", upstream_ok,
                "上游健康检查通过" if upstream_ok else f"上游 /api/health 返回 HTTP {status} 或无效正文",
            ))
        except Exception as exc:
            checks.append(_check(
                "upstream_api", "上游探针 API", False,
                f"无法访问 {s.upstream_url}/api/health（{type(exc).__name__}）。检查 ONECLICK_UPSTREAM、本机网络或代理。",
            ))

        # 2/3. Exact payload digests are the deployment proof. No baseline fallback.
        for check_id, label, remote_path, expected, what in (
            ("remote_outer", "远端 outer candidate E", s.remote_outer_path, s.expected_outer_sha256, "candidate E outer"),
            ("remote_engine", "远端 Engine candidate B", s.remote_engine_path, s.expected_engine_sha256, "candidate B Engine"),
        ):
            if not upstream_ok:
                checks.append(_check(check_id, label, False, "上游不可达，无法核对远端载荷。"))
                continue
            try:
                status, body, _ = await self._get(remote_path, max(12.0, s.upstream_timeout))
                actual = _sha256_bytes(body)
                ok = status == 200 and actual == expected
                if ok:
                    detail = f"远端实际字节 SHA-256 匹配 {expected[:12]}"
                elif status != 200:
                    detail = f"远端 {remote_path} 返回 HTTP {status}，尚未暂存 {what}。"
                else:
                    detail = (
                        f"远端当前为 {actual[:12]}，不是已验证的 {what}（{expected[:12]}）。"
                        "很可能仍是官方或旧基线，已阻止运行。"
                    )
                checks.append(_check(check_id, label, ok, detail))
            except Exception as exc:
                checks.append(_check(check_id, label, False, f"读取远端载荷失败（{type(exc).__name__}）。"))

        # 4. Autopilot must be served by the page. Merely having full-mode DOM
        # is not enough: a one-click run needs the page to drive itself.
        if not upstream_ok:
            checks.append(_check("remote_autopilot", "远端自动触发", False, "上游不可达，无法核对 autopilot。"))
        else:
            try:
                status, body, _ = await self._get("/", s.upstream_timeout)
                root = body.decode("utf-8", "replace")
                marker = re.search(r"coruna-oneclick-autopilot|data-coruna-oneclick|auto_p3\.js", root, re.I)
                script_ok = True
                script_detail = ""
                if marker and "auto_p3.js" in root and "data-coruna-oneclick" not in root:
                    try:
                        js_status, js_body, _ = await self._get("/auto_p3.js", s.upstream_timeout)
                        script_ok = js_status == 200 and len(js_body) > 50
                        script_detail = "" if script_ok else f" /auto_p3.js 返回 HTTP {js_status}"
                    except Exception as exc:
                        script_ok = False
                        script_detail = f" /auto_p3.js 无法读取（{type(exc).__name__}）"
                ok = status == 200 and bool(marker) and script_ok
                detail = (
                    "页面已引用 one-click autopilot"
                    if ok else
                    "页面未检测到 one-click autopilot 标记（coruna-oneclick-autopilot / data-coruna-oneclick）。"
                    "请暂存 oneclick/autopilot.js 并让远端首页加载它，否则设备不会自动选择 full 并点击运行。"
                    + script_detail
                )
                checks.append(_check("remote_autopilot", "远端自动触发", ok, detail))
            except Exception as exc:
                checks.append(_check("remote_autopilot", "远端自动触发", False, f"读取远端首页失败（{type(exc).__name__}）。"))
        return checks

    async def run(self, force: bool = False) -> dict[str, Any]:
        local, remote = await asyncio.gather(self.local_checks(), self.remote_checks())
        checks = [*local, *remote]
        ready = all(item["ok"] for item in checks if item["blocking"])
        if self._owns_session and self.session is not None:
            await self.session.close()
            self.session = None
            self._owns_session = False
        return {"ready": ready, "mode": "real", "checked_at": utc_now(), "checks": checks}
