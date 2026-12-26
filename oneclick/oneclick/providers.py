from __future__ import annotations

import re
from typing import Any

import aiohttp


class UpstreamError(RuntimeError):
    pass


class HttpProbeProvider:
    """Poll the existing Coruna backend read-only /api/probes ring."""

    def __init__(self, session: aiohttp.ClientSession, settings: Any) -> None:
        self.session = session
        self.settings = settings

    async def fetch_probes(self) -> list[dict[str, Any]]:
        url = self.settings.upstream_url + "/api/probes"
        timeout = aiohttp.ClientTimeout(total=self.settings.upstream_timeout)
        try:
            async with self.session.get(url, timeout=timeout, allow_redirects=True) as response:
                if response.status != 200:
                    raise UpstreamError(f"/api/probes returned HTTP {response.status}")
                payload = await response.json(content_type=None)
        except UpstreamError:
            raise
        except Exception as exc:
            raise UpstreamError(f"probe fetch failed: {type(exc).__name__}") from exc
        if not isinstance(payload, dict) or not payload.get("ok"):
            raise UpstreamError("probe API returned an invalid document")
        probes = payload.get("probes")
        if not isinstance(probes, list):
            raise UpstreamError("probe API returned no list")
        return probes


class HttpSessionProvider:
    """Optional browser-side phase telemetry from the existing sessions API."""

    def __init__(self, session: aiohttp.ClientSession, settings: Any) -> None:
        self.session = session
        self.settings = settings

    async def fetch_sessions(self) -> list[dict[str, Any]]:
        url = self.settings.upstream_url + "/api/sessions"
        timeout = aiohttp.ClientTimeout(total=min(4.0, self.settings.upstream_timeout))
        async with self.session.get(url, timeout=timeout, allow_redirects=True) as response:
            if response.status != 200:
                raise UpstreamError(f"/api/sessions returned HTTP {response.status}")
            payload = await response.json(content_type=None)
        if not isinstance(payload, dict) or not payload.get("ok"):
            raise UpstreamError("sessions API returned an invalid document")
        sessions = payload.get("sessions")
        return sessions if isinstance(sessions, list) else []

    async def fetch_session(self, session_id: str) -> dict[str, Any] | None:
        if not re.fullmatch(r"[a-f0-9]{16,64}", session_id):
            return None
        url = self.settings.upstream_url + "/api/session/" + session_id
        timeout = aiohttp.ClientTimeout(total=min(4.0, self.settings.upstream_timeout))
        async with self.session.get(url, timeout=timeout, allow_redirects=True) as response:
            if response.status == 404:
                return None
            if response.status != 200:
                raise UpstreamError(f"/api/session returned HTTP {response.status}")
            payload = await response.json(content_type=None)
        return payload if isinstance(payload, dict) else None
