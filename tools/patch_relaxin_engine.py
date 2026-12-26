#!/usr/bin/env python3
"""Apply the documented adopt-credential trampoline to a user-supplied Engine slice.

This script does not ship or download Relaxin. You must provide your own local
copy produced by the project you are authorised to use. The expected input is
the official arm64e thin slice (1,171,120 bytes) matching the SHA-256 below.
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

OFFSET = 0x7B7D8
PATCH_SIZE = 56
EXPECTED_INPUT_SHA256 = "bec95588b2a90d7dbf5cf93d82e64fd33a1744fdc9f5a6bfd83f1c1883a630bd"
EXPECTED_OUTPUT_SHA256 = "144e47a6ec952aaad0d4d30b7eb667c48824db6f8c23797f74573fef0f80d212"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> None:
    here = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="user-supplied official arm64e RelaxinEngine slice")
    parser.add_argument("output", type=Path, help="where to write the patched diagnostic Engine")
    parser.add_argument(
        "--trampoline",
        type=Path,
        default=here / "src" / "engine" / "adopt_trampoline.bin",
        help="56-byte trampoline blob from this repository",
    )
    args = parser.parse_args()
    original = bytearray(args.input.read_bytes())
    if sha256(original) != EXPECTED_INPUT_SHA256:
        raise SystemExit("input SHA-256 does not match the pinned official arm64e slice")
    patch = args.trampoline.read_bytes()
    if len(patch) != PATCH_SIZE:
        raise SystemExit(f"trampoline must be {PATCH_SIZE} bytes, got {len(patch)}")
    if OFFSET + PATCH_SIZE > len(original):
        raise SystemExit("input is too short")
    original[OFFSET:OFFSET + PATCH_SIZE] = patch
    result = bytes(original)
    digest = sha256(result)
    if digest != EXPECTED_OUTPUT_SHA256:
        raise SystemExit(f"unexpected patched SHA-256: {digest}")
    args.output.write_bytes(result)
    print(f"wrote {args.output} ({len(result)} bytes)")
    print(f"sha256 {digest}")


if __name__ == "__main__":
    main()
