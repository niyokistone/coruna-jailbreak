from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path


OUTER_E_SHA256 = "e3a6801dd3736bb5a1b772f56e3171666a3381c63d891e8621a6e08676ccb6bb"
ENGINE_B_SHA256 = "144e47a6ec952aaad0d4d30b7eb667c48824db6f8c23797f74573fef0f80d212"
LIBJAILBREAK_BASE_SHA256 = "8755127924324aac090430e6fd1dec73d8f93ee2299fcac2241df1f75c094578"


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _float(name: str, default: float) -> float:
    raw = _env(name)
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise SystemExit(f"{name} must be a number") from exc


@dataclass
class Settings:
    project_dir: Path
    private_root: Path
    static_dir: Path
    state_dir: Path
    host: str = "127.0.0.1"
    port: int = 8765
    mock: bool = False
    upstream_url: str = "https://upstream.invalid"
    rsd_addr: str = ""
    relay_mode: str = "managed"  # managed | external | disabled
    relay_script: Path | None = None
    relay_bind: str = "0.0.0.0"
    relay_port: int = 8080
    relay_upstream: str = "https://upstream.invalid"
    device_url_scheme: str = "http"
    device_url_host: str = "192.0.2.10"
    device_url_port: int | None = None
    python_exe: str = sys.executable
    driver_script: Path | None = None
    pymd_wrapper: Path | None = None
    outer_candidate: Path | None = None
    engine_candidate: Path | None = None
    libjailbreak_baseline: Path | None = None
    expected_outer_sha256: str = OUTER_E_SHA256
    expected_engine_sha256: str = ENGINE_B_SHA256
    expected_libjailbreak_sha256: str = LIBJAILBREAK_BASE_SHA256
    remote_outer_path: str = "/payloads/TweakLoader.dylib"
    remote_engine_path: str = "/native/relaxin/patched/RelaxinEngine.dylib"
    poll_interval: float = 0.06
    process_interval: float = 0.2
    preflight_interval: float = 30.0
    session_interval: float = 0.2
    upstream_timeout: float = 6.0
    run_timeout: float = 300.0
    driver_timeout: float = 180.0
    keepalive_interval: float = 6.0
    keepalive_x: float = 0.985
    keepalive_y: float = 0.50
    mock_speed: float = 1.0
    max_events: int = 400

    @property
    def device_entry(self) -> str:
        port = self.device_url_port or self.relay_port
        return f"{self.device_url_scheme}://{self.device_url_host}:{port}/"


def parse_settings(argv: list[str] | None = None) -> Settings:
    project_dir = Path(__file__).resolve().parent.parent
    private_root = project_dir.parent
    default_mock = _env("ONECLICK_MOCK") == "1"
    default_poll = 0.06 if default_mock else 0.35
    parser = argparse.ArgumentParser(description="Coruna Jailbreak private one-click console")
    parser.add_argument("--host", default=_env("ONECLICK_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(_env("ONECLICK_PORT", "8765")))
    parser.add_argument("--mock", action="store_true", default=default_mock,
                        help="explicit local demo only; never a fallback for production")
    parser.add_argument("--real", action="store_true", help="force real mode even if ONECLICK_MOCK is set")
    parser.add_argument("--state-dir", default=_env("ONECLICK_STATE_DIR", str(project_dir / "state")))
    parser.add_argument("--upstream", default=_env("ONECLICK_UPSTREAM", "https://upstream.invalid"))
    parser.add_argument("--rsd-addr", default=_env("ONECLICK_RSD_ADDR", ""))
    parser.add_argument("--relay-mode", choices=["managed", "external", "disabled"],
                        default=_env("ONECLICK_RELAY_MODE", "managed"))
    parser.add_argument("--relay-port", type=int, default=int(_env("ONECLICK_RELAY_PORT", "8080")))
    parser.add_argument("--relay-bind", default=_env("ONECLICK_RELAY_BIND", "0.0.0.0"))
    parser.add_argument("--relay-upstream", default=_env("ONECLICK_RELAY_UPSTREAM", ""))
    parser.add_argument("--python", default=_env("ONECLICK_PYTHON", sys.executable))
    args = parser.parse_args(argv)
    mock = False if args.real else bool(args.mock)

    def pick(env_name: str, cli_value: str, fallback: str) -> str:
        return cli_value or _env(env_name, fallback)

    upstream = args.upstream.rstrip("/")
    relay_upstream = (args.relay_upstream or upstream).rstrip("/")
    relay_port = args.relay_port
    device_port_raw = _env("ONECLICK_DEVICE_URL_PORT")
    device_port = int(device_port_raw) if device_port_raw else relay_port
    mock_speed = _float("ONECLICK_MOCK_SPEED", 1.0)
    if mock_speed <= 0:
        raise SystemExit("ONECLICK_MOCK_SPEED must be positive")
    poll_default = 0.06 if mock else 0.35
    process_default = 0.2 if mock else 2.0
    session_default = 0.2 if mock else 0.8
    state_dir = Path(args.state_dir).resolve()
    return Settings(
        project_dir=project_dir,
        private_root=private_root,
        static_dir=project_dir / "static",
        state_dir=state_dir,
        host=args.host,
        port=args.port,
        mock=mock,
        upstream_url=upstream,
        rsd_addr=args.rsd_addr,
        relay_mode=args.relay_mode,
        relay_script=Path(pick("ONECLICK_RELAY_SCRIPT", "", str(private_root / "local_relay.py"))),
        relay_bind=args.relay_bind,
        relay_port=relay_port,
        relay_upstream=relay_upstream or upstream,
        device_url_scheme=_env("ONECLICK_DEVICE_URL_SCHEME", "http"),
        device_url_host=_env("ONECLICK_DEVICE_URL_HOST", "192.0.2.10"),
        device_url_port=device_port,
        python_exe=args.python,
        driver_script=Path(pick("ONECLICK_DRIVER_SCRIPT", "", str(project_dir / "rsd_driver.py"))),
        pymd_wrapper=Path(pick("ONECLICK_PYMD_WRAPPER", "", str(private_root / "tools" / "pymd_userspace.py"))),
        outer_candidate=Path(pick(
            "ONECLICK_OUTER_CANDIDATE", "",
            str(project_dir / "artifacts" / "TweakLoader.patched.dylib"),
        )),
        engine_candidate=Path(pick(
            "ONECLICK_ENGINE_CANDIDATE", "",
            str(project_dir / "artifacts" / "RelaxinEngine.patched.dylib"),
        )),
        libjailbreak_baseline=Path(pick(
            "ONECLICK_LIBJAILBREAK_BASELINE", "",
            str(project_dir / "artifacts" / "libjailbreak.baseline.dylib"),
        )),
        poll_interval=max(0.002, _float("ONECLICK_POLL_INTERVAL", poll_default)),
        process_interval=max(0.002, _float("ONECLICK_PROCESS_INTERVAL", process_default)),
        preflight_interval=max(1.0, _float("ONECLICK_PREFLIGHT_INTERVAL", 30.0)),
        session_interval=max(0.002, _float("ONECLICK_SESSION_INTERVAL", session_default)),
        upstream_timeout=max(1.0, _float("ONECLICK_UPSTREAM_TIMEOUT", 6.0)),
        run_timeout=max(1.0, _float("ONECLICK_RUN_TIMEOUT", 300.0)),
        driver_timeout=max(10.0, _float("ONECLICK_DRIVER_TIMEOUT", 180.0)),
        keepalive_interval=max(0.5, _float("ONECLICK_KEEPALIVE_INTERVAL", 6.0)),
        keepalive_x=_float("ONECLICK_KEEPALIVE_X", 0.985),
        keepalive_y=_float("ONECLICK_KEEPALIVE_Y", 0.50),
        mock_speed=mock_speed,
    )


def mock_settings(project_dir: Path | None = None, **overrides) -> Settings:
    """Deterministic in-process settings for tests and local demos."""
    from dataclasses import replace

    base = project_dir or Path(__file__).resolve().parent.parent
    private_root = base.parent
    settings = Settings(
        project_dir=base,
        private_root=private_root,
        static_dir=base / "static",
        state_dir=base / "state",
        mock=True,
        relay_script=private_root / "local_relay.py",
        driver_script=base / "rsd_driver.py",
        pymd_wrapper=private_root / "tools" / "pymd_userspace.py",
        outer_candidate=private_root / "custom-host" / "build" / "TweakLoader.loader_candidateE.dylib",
        engine_candidate=private_root / "research" / "l5b-scratch" / "candidate-b" / "RelaxinEngine.candidateB.dylib",
        libjailbreak_baseline=private_root / "evidence" / "libjailbreak.baseline.bak",
        poll_interval=0.01,
        process_interval=0.01,
        session_interval=0.01,
        upstream_timeout=2.0,
        run_timeout=8.0,
        driver_timeout=8.0,
        keepalive_interval=1.0,
        mock_speed=0.01,
        preflight_interval=30.0,
    )
    return replace(settings, **overrides)
