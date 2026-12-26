from __future__ import annotations

import hashlib
import json
import re
from typing import Any

MASK64 = (1 << 64) - 1

TASK_NAMES = {
    1: ("TargetConfirmation", "目标确认"),
    2: ("KernelCacheAcquisition", "内核缓存读取"),
    3: ("KernelCacheLayoutAnalysis", "内核缓存布局分析"),
    4: ("KernelAccessAcquisition", "内核访问获取"),
    5: ("PrivilegeEscalation", "提权"),
    6: ("BootstrapPreparation", "Bootstrap 准备"),
    7: ("BaseBinTrust", "BaseBin 信任"),
    8: ("LaunchdHandoff", "launchd 交接"),
    9: ("JailbreakdCheckin", "jailbreakd 登记"),
    10: ("SystemHookActivation", "SystemHook 激活"),
    11: ("BootstrapFinalization", "Bootstrap 收尾"),
    12: ("UserspaceReboot", "用户态重启"),
}

UPDATE_STATUS = {0: "进行中", 1: "成功"}
HEARTBEAT_KEYS = ("detect", "available", "root_hidden", "installed_basebin")


def u64(value: Any) -> int:
    try:
        return int(value) & MASK64
    except (TypeError, ValueError, OverflowError):
        return 0


def hex64(value: Any) -> str:
    return f"0x{u64(value):x}"


def probe_fingerprint(entry: dict[str, Any]) -> str:
    canonical = json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _event(kind: str, level: str, message: str, *, visibility: str = "key",
           phase: str | None = None, raw_code: int | None = None,
           hints: dict[str, Any] | None = None) -> dict[str, Any]:
    event: dict[str, Any] = {
        "kind": kind,
        "level": level,
        "visibility": visibility,
        "message": message,
    }
    if phase:
        event["phase"] = phase
    if raw_code is not None:
        event["raw_code"] = raw_code
    if hints:
        event["hints"] = hints
    return event


def decode_update(ft: Any, dec: Any) -> dict[str, Any]:
    ft_i, dec_i = u64(ft), u64(dec)
    position = (ft_i >> 32) & 0xFFFFFFFF
    count = ft_i & 0xFFFFFFFF
    stage = (dec_i >> 32) & 0xFFFFFFFF
    status = dec_i & 0xFFFFFFFF
    name_en, name_zh = TASK_NAMES.get(position, (f"Task {position}", f"任务 {position}"))
    status_text = UPDATE_STATUS.get(status, f"异常 status={status}")
    return {
        "position": position,
        "count": count,
        "stage": stage,
        "status": status,
        "task": name_en,
        "task_zh": name_zh,
        "status_text": status_text,
    }


def decode_heartbeat(arena: Any) -> dict[str, bool]:
    bits = u64(arena)
    return {
        "root_hidden": bool(bits & 1),
        "installed_basebin": bool(bits & 2),
    }


def _chunk_bytes(data: dict[str, Any]) -> bytes:
    raw = b"".join(
        u64(data.get(key)).to_bytes(8, "little")
        for key in ("choma_ft", "xpf_dec", "arena")
    )
    return raw


def _printable(data: bytes) -> tuple[bytes, bool]:
    nul = data.find(b"\x00")
    short = nul >= 0
    if short:
        data = data[:nul]
    return data.replace(b"\r", b"").replace(b"\x00", b""), short


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def sanitize_text(data: bytes, limit: int = 700) -> str:
    text = data.decode("utf-8", "replace")
    text = _ANSI_RE.sub("", text)
    text = "".join(ch for ch in text if ch == "\t" or ch == "\n" or ord(ch) >= 32)
    text = text.replace("\r", "").strip()
    if len(text) > limit:
        text = text[:limit] + " …"
    return text


def _native_level_visibility(text: str) -> tuple[str, str]:
    low = text.lower()
    if any(word in low for word in ("failed phase=", "fatal", "panic", "abort", " error")):
        return "warn", "key"
    key = any(word in low for word in (
        "[5/12]", "[6/12]", "[7/12]", "[8/12]", "[9/12]", "[10/12]", "[11/12]", "[12/12]",
        "complete", "published", "verified", "handoff", "check-in", "reboot",
        "bootstrap finalization", "kernel_access", "jailbroken", "root published",
    ))
    return ("info", "key") if key else ("debug", "all")


def _log_hints(text: str) -> dict[str, Any]:
    low = text.lower()
    milestone = None
    if "privilege escalation complete" in low:
        milestone = 5
    elif "bootstrap preparation complete" in low:
        milestone = 6
    elif "basebin trust cache verified" in low or "trust cache published" in low:
        milestone = 7
    elif "launchd primitive handoff completed" in low:
        milestone = 8
    elif "jailbreakd check-in completed" in low:
        milestone = 9
    elif "bootstrap finalization completed" in low:
        milestone = 11
    hints: dict[str, Any] = {}
    if milestone is not None:
        hints["milestone"] = milestone
    if any(marker in low for marker in (
        "reboot_spawn", "reboot_ready", "reboot_release", "ioregistry_snapshot",
        "kernel_access_finalize status=0",
    )):
        hints["reboot_signal"] = True
    if "failed phase=" in low:
        hints["native_failure"] = text[:240]
    return hints


class ProbeInterpreter:
    """Turn raw Coruna host probes into operator events and state hints.

    The interpreter is intentionally stateful: native Engine logs arrive as
    fixed-size 24-byte chunks (probe codes 2000..), and the optional diagnostic
    log file arrives as ordered 24-byte chunks (1200..1247).
    """

    def __init__(self) -> None:
        self._native: dict[int, dict[str, Any]] = {}
        self._diag: dict[int, dict[str, Any]] = {}
        self._errbuf: dict[int, dict[str, Any]] = {}

    def feed(self, entry: dict[str, Any]) -> list[dict[str, Any]]:
        data = entry.get("data") if isinstance(entry, dict) else None
        if not isinstance(data, dict):
            return []
        try:
            code = int(data.get("code"))
        except (TypeError, ValueError):
            return []
        pid = int(data.get("pid") or 0)
        uid = data.get("uid")
        if 2000 <= code <= 2099:
            return self._feed_native(pid, code, data)
        if 1200 <= code <= 1247:
            return self._feed_diag(pid, code, data)
        if 903 <= code <= 918:
            self._feed_errbuf(pid, code - 903, data)
            return []
        if code == 0:
            return [_event(
                "outer", "success",
                f"外层宿主已执行 · code 0 · SpringBoard pid {pid} · uid {uid}",
                phase="handoff",
                raw_code=code,
                hints={"outer": {"pid": pid, "uid": uid}},
            )]
        if code == 900:
            bits = decode_heartbeat(data.get("arena"))
            detect = bool(u64(data.get("choma_ft")))
            available = bool(u64(data.get("xpf_dec")))
            message = (
                f"Engine 心跳 · detectJailbroken={int(detect)} · isAvailable={int(available)}"
                f" · activeRootHide={int(bits['root_hidden'])}"
                f" · basebinMatch={int(bits['installed_basebin'])}"
            )
            hints = {
                "heartbeat": {
                    "detect": detect, "available": available, **bits,
                    "pid": pid, "uid": uid,
                }
            }
            return [_event("heartbeat", "debug", message, visibility="all", raw_code=code, hints=hints)]
        if code == 901:
            decoded = decode_update(data.get("choma_ft"), data.get("xpf_dec"))
            if not (1 <= decoded["position"] <= 64 and 0 < decoded["count"] <= 64):
                return [_event(
                    "raw", "warn",
                    f"收到无法解码的 Engine 更新探针 · ft={hex64(data.get('choma_ft'))}"
                    f" · dec={hex64(data.get('xpf_dec'))}",
                    visibility="all", raw_code=code, hints={"invalid_update": True},
                )]
            decoded["pid"] = pid
            decoded["uid"] = uid
            decoded["message_hash"] = u64(data.get("arena"))
            return [_event(
                "update", "success" if decoded["status"] == 1 else "info",
                f"Engine {decoded['position']}/{decoded['count']} · {decoded['task_zh']}"
                f" · {decoded['status_text']} · stage={decoded['stage']}",
                phase="engine", raw_code=code, hints={"update": decoded},
            )]
        if code == 902:
            error_code = u64(data.get("choma_ft"))
            domain_hash = u64(data.get("xpf_dec"))
            packed = u64(data.get("arena"))
            hints = {
                "completion": {
                    "error_code": error_code,
                    "domain_hash": domain_hash,
                    "description_hash": packed & 0xFFFFFFFF,
                    "userinfo_hash": (packed >> 32) & 0xFFFFFFFF,
                    "pid": pid, "uid": uid,
                }
            }
            if error_code:
                message = f"Engine 完成回调返回错误 · code={error_code} · pid {pid}"
                return [_event("completion", "error", message, raw_code=code, hints=hints)]
            return [_event(
                "completion", "info", "Engine 完成回调无错误（仍需等待重启后的进程证据）",
                visibility="all", raw_code=code, hints=hints,
            )]
        if code == 3150:
            return [_event(
                "adopt", "info",
                f"凭据桥定位 · self={hex64(data.get('choma_ft'))}"
                f" · old ucred={hex64(data.get('xpf_dec'))}"
                f" · kernel_proc={hex64(data.get('arena'))} · uid {uid}",
                raw_code=code,
                hints={"adopt": {"stage": "located", "pid": pid}},
            )]
        if code == 3151:
            update_status = u64(data.get("choma_ft"))
            ids = u64(data.get("xpf_dec"))
            ok = update_status == 0 and ids == 0
            if ok:
                message = f"凭据更新成功 · proc_update=0 · uid/euid/gid/egid 全为 0 · 新 ucred={hex64(data.get('arena'))}"
                level = "success"
            else:
                message = (
                    f"凭据更新检查未通过 · proc_update={update_status}"
                    f" · packed_ids={hex64(ids)} · 当前 uid {uid}"
                )
                level = "warn"
            return [_event(
                "adopt", level, message, raw_code=code,
                hints={"adopt": {"stage": "updated", "ok": ok, "pid": pid, "update_status": update_status, "ids": ids}},
            )]
        if code == 3152:
            var_fd = u64(data.get("choma_ft"))
            rc = u64(data.get("xpf_dec"))
            rollback = u64(data.get("arena"))
            ok = rc == 0 and rollback == 0 and not (var_fd & (1 << 63))
            if ok:
                message = f"提权 helper 完成 · /var fd={var_fd} · rc=0 · 未触发回滚"
                level = "success"
            else:
                message = (
                    f"提权 helper 失败 · /var fd={hex64(var_fd)} · rc={rc}"
                    f" · rollback={hex64(rollback)}"
                )
                level = "error"
            return [_event(
                "adopt", level, message, raw_code=code,
                hints={"adopt": {"stage": "verified", "ok": ok, "rc": rc, "var_fd": var_fd, "rollback": rollback, "pid": pid}},
            )]
        if 100 <= code <= 899:
            return [_event(
                "raw", "debug",
                f"诊断探针 · code={code} · ft={hex64(data.get('choma_ft'))}"
                f" · dec={hex64(data.get('xpf_dec'))} · arena={hex64(data.get('arena'))} · pid {pid}",
                visibility="all", raw_code=code,
            )]
        return [_event(
            "raw", "debug",
            f"未映射探针 · code={data.get('code')} · pid {pid} · uid {uid}"
            f" · ft={hex64(data.get('choma_ft'))} · dec={hex64(data.get('xpf_dec'))}",
            visibility="all",
        )]

    def _feed_native(self, pid: int, code: int, data: dict[str, Any]) -> list[dict[str, Any]]:
        idx = code - 2000
        raw = _chunk_bytes(data)
        payload, short = _printable(raw)
        out: list[dict[str, Any]] = []
        state = self._native.get(pid)
        if idx == 0:
            if state is not None:
                out.extend(self._finish_native(pid))
            state = {"next": 0, "buf": bytearray()}
            self._native[pid] = state
        if state is None or idx != state["next"]:
            if state is not None:
                out.extend(self._finish_native(pid))
            if idx != 0:
                text = sanitize_text(payload)
                if text:
                    level, visibility = _native_level_visibility(text)
                    out.append(_event("native_log", level, text, visibility=visibility, hints=_log_hints(text)))
                return out
            state = {"next": 0, "buf": bytearray()}
            self._native[pid] = state
        state["buf"].extend(payload)
        state["next"] = idx + 1
        # The fixed buffer is 11 chunks in candidate E. A short chunk is a
        # terminator; a full 11th chunk also ends this native line.
        if short or idx >= 10:
            out.extend(self._finish_native(pid))
        return out

    def _finish_native(self, pid: int) -> list[dict[str, Any]]:
        state = self._native.pop(pid, None)
        if not state or not state["buf"]:
            return []
        text = sanitize_text(bytes(state["buf"]))
        if not text:
            return []
        level, visibility = _native_level_visibility(text)
        return [_event("native_log", level, text, visibility=visibility, hints=_log_hints(text))]

    def _feed_diag(self, pid: int, code: int, data: dict[str, Any]) -> list[dict[str, Any]]:
        idx = code - 1200
        raw = _chunk_bytes(data)
        out: list[dict[str, Any]] = []
        state = self._diag.get(pid)
        if state is None or idx != state["next"]:
            if state is not None:
                out.extend(self._flush_diag(pid))
            state = {"next": idx, "buf": bytearray()}
            self._diag[pid] = state
        state["buf"].extend(raw)
        state["next"] = idx + 1
        # Complete ASCII lines immediately. NUL is the chunk padding byte.
        while True:
            buf = state["buf"]
            positions = [p for p in (buf.find(b"\n"), buf.find(b"\x00")) if p >= 0]
            if not positions:
                break
            cut = min(positions)
            line = bytes(buf[:cut])
            del buf[: cut + 1]
            text = sanitize_text(line)
            if text:
                out.extend(self._diag_event(text))
        if len(state["buf"]) > 512:
            text = sanitize_text(bytes(state["buf"]))
            state["buf"].clear()
            if text:
                out.extend(self._diag_event(text))
        return out

    def _diag_event(self, text: str) -> list[dict[str, Any]]:
        low = text.lower()
        if any(word in low for word in ("error", "failed", "fatal", "abort")):
            return [_event("diag_log", "warn", f"[diag] {text}", visibility="key")]
        return [_event("diag_log", "debug", f"[diag] {text}", visibility="all")]

    def _flush_diag(self, pid: int) -> list[dict[str, Any]]:
        state = self._diag.pop(pid, None)
        if not state:
            return []
        text = sanitize_text(bytes(state["buf"]))
        return self._diag_event(text) if text else []

    def _feed_errbuf(self, pid: int, idx: int, data: dict[str, Any]) -> None:
        if idx == 0:
            self._errbuf[pid] = {"next": 0, "chunks": {}}
        state = self._errbuf.get(pid)
        if state is None or idx != state["next"]:
            # Only decode contiguous chunks; an evicted prefix or hole must
            # not be presented as a clean error description.
            return
        state["chunks"][idx] = _chunk_bytes(data)
        state["next"] = idx + 1

    def flush(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for pid in list(self._native):
            out.extend(self._finish_native(pid))
        for pid in list(self._diag):
            out.extend(self._flush_diag(pid))
        for pid, state in list(self._errbuf.items()):
            chunks = state["chunks"]
            if not chunks:
                continue
            raw = bytearray()
            idx = 0
            while idx in chunks:
                raw.extend(chunks[idx].split(b"\x00", 1)[0])
                idx += 1
            text = sanitize_text(bytes(raw))
            if text:
                out.append(_event("engine_error_text", "error", f"Engine 错误描述 · {text}"))
        self._errbuf.clear()
        return out
