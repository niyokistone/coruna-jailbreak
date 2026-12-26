#!/usr/bin/env python3
"""outer-direct patch: run a raw ARM64e blob from TweakLoader's RX __SBTweak slot.

The outer TweakLoader is already accepted and executed in SpringBoard through
Coruna's native bridge. dlopen() of any newly written file is rejected by
kernel AMFI. This patch keeps execution inside the already-mapped outer text:
  * copies a self-contained position-independent raw blob into __SBTweak
  * replaces _dyld_lv_bypass_init's first instruction with a branch to it
  * repairs the outer hash-only CodeDirectories in place.
No new Mach-O is mapped executable by the kernel.
"""
from __future__ import annotations

import argparse
import struct
from pathlib import Path
from types import SimpleNamespace

from patch_tweakloader import PatchError, parse_outer_layout, repair_code_directories, sha256_hex, verify_code_directories

PINNED_BASE_SHA256 = "5d88db48f34a971f2941000e27e05cf110f9f0b43bbe2a7e93ee8dcce3ff4dee"
FUNC_VA = 0x43CC          # arm64e _dyld_lv_bypass_init
# Page-aligned (0x4000) runtime placement. The C raw is linked with its first
# section at VM 0x4000; ADRP/ADRL literal references only stay valid if the
# runtime raw base has the same alignment mod 0x4000. Placing it at 0x5280
# silently made every C ADRP read 0x280 bytes early (wrong sockaddr/path).
CODE_VA = 0x8000
ARM64_SLICE_OFFSET = 0x4000
ARM64_SLICE_SIZE = 0xAB340
ARM64_FUNC_VA = 0x4340    # arm64 _dyld_lv_bypass_init
ARM64_CODE_VA = 0x8000    # same page-aligned VA in the arm64 slice slot
ARM64_SECTION_VA = 0x51BF
ARM64_SECTION_SIZE = 0x13570
ARM64_SIG_OFFSET = 0xA8EC0
ARM64_SIG_SIZE = 0x2480
EXPECTED_SECTION_OFFSET = 0x527F
EXPECTED_SECTION_SIZE = 0x13490


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, type=Path)
    parser.add_argument("--raw", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--allow-unexpected-base", action="store_true")
    args = parser.parse_args()

    base = args.base.read_bytes()
    digest = sha256_hex(base)
    if not args.allow_unexpected_base and digest != PINNED_BASE_SHA256:
        raise SystemExit(f"unexpected base SHA-256 {digest}; refusing to guess layout")
    layout = parse_outer_layout(base)
    sec = layout.section
    if sec.sectname != "__SBTweak" or sec.offset != EXPECTED_SECTION_OFFSET or sec.size != EXPECTED_SECTION_SIZE:
        raise SystemExit(f"unexpected __SBTweak layout: va={sec.addr:#x} off={sec.offset:#x} size={sec.size:#x}")
    if sec.addr != EXPECTED_SECTION_OFFSET:
        raise SystemExit(f"unexpected __SBTweak VM address {sec.addr:#x}")
    if layout.arch.offset != 0xB0000:
        raise SystemExit(f"unexpected arm64e slice offset {layout.arch.offset:#x}")

    raw = args.raw.read_bytes()
    if not raw:
        raise SystemExit("empty raw blob")
    code_delta = CODE_VA - sec.addr
    capacity = sec.size - code_delta
    if len(raw) > capacity:
        raise SystemExit(f"raw blob too large: {len(raw)} > {capacity} bytes spare in slot")
    delta = CODE_VA - FUNC_VA
    if delta % 4 or not (-(1 << 27) <= delta < (1 << 27)):
        raise SystemExit(f"branch out of range or unaligned: {delta:#x}")
    branch = 0x14000000 | ((delta // 4) & 0x03FFFFFF)

    out = bytearray(base)
    slice_off = layout.arch.offset
    code_file_off = slice_off + sec.offset + code_delta
    out[code_file_off:code_file_off + len(raw)] = raw
    out[slice_off + FUNC_VA:slice_off + FUNC_VA + 4] = struct.pack("<I", branch)

    # Also patch the arm64 slice so slice selection cannot silently bypass us.
    arm64_delta = ARM64_CODE_VA - ARM64_SECTION_VA
    arm64_capacity = ARM64_SECTION_SIZE - arm64_delta
    if len(raw) > arm64_capacity:
        raise SystemExit(f"raw blob too large for arm64 slot: {len(raw)} > {arm64_capacity}")
    arm64_branch_delta = ARM64_CODE_VA - ARM64_FUNC_VA
    if arm64_branch_delta % 4:
        raise SystemExit("arm64 branch unaligned")
    arm64_branch = 0x14000000 | ((arm64_branch_delta // 4) & 0x03FFFFFF)
    arm64_file_off = ARM64_SLICE_OFFSET + ARM64_CODE_VA
    out[arm64_file_off:arm64_file_off + len(raw)] = raw
    arm64_func_file_off = ARM64_SLICE_OFFSET + ARM64_FUNC_VA
    arm64_original = base[arm64_func_file_off:arm64_func_file_off + 4]
    out[arm64_func_file_off:arm64_func_file_off + 4] = struct.pack("<I", arm64_branch)
    if args.output.exists():
        raise SystemExit(f"refusing to overwrite existing {args.output}")
    report = repair_code_directories(out, layout)
    arm64_layout = SimpleNamespace(
        arch=SimpleNamespace(offset=ARM64_SLICE_OFFSET, size=ARM64_SLICE_SIZE),
        sig_offset=ARM64_SIG_OFFSET,
        sig_size=ARM64_SIG_SIZE,
    )
    arm64_report = repair_code_directories(out, arm64_layout)  # type: ignore[arg-type]
    slice_data = bytes(out[slice_off:slice_off + layout.arch.size])
    verification = verify_code_directories(slice_data, layout.sig_offset, layout.sig_size)
    for item in verification:
        if item.get("bad_pages") or item.get("valid_slots") != item.get("total_slots"):
            raise SystemExit(f"CodeDirectory verification failed: {item}")
    arm64_slice = bytes(out[ARM64_SLICE_OFFSET:ARM64_SLICE_OFFSET + ARM64_SLICE_SIZE])
    arm64_verification = verify_code_directories(arm64_slice, ARM64_SIG_OFFSET, ARM64_SIG_SIZE)
    for item in arm64_verification:
        if item.get("bad_pages") or item.get("valid_slots") != item.get("total_slots"):
            raise SystemExit(f"arm64 CodeDirectory verification failed: {item}")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(out)
    result = sha256_hex(out)
    print("outer-direct patch")
    print(f"  base       : {args.base} ({len(base)} bytes, sha256={digest})")
    print(f"  raw        : {args.raw} ({len(raw)} bytes, sha256={sha256_hex(raw)})")
    print(f"  arm64e     : slice={slice_off:#x} size={layout.arch.size:#x}")
    print(f"  slot       : __SBTweak va={sec.addr:#x} size={sec.size:#x}; blob at {CODE_VA:#x} file={code_file_off:#x}, spare={capacity-len(raw)}")
    print(f"  control    : {FUNC_VA:#x}: original_first4={base[slice_off+FUNC_VA:slice_off+FUNC_VA+4].hex()} -> {branch:#010x} (B {delta:+#x})")
    print(f"  arm64      : slice={ARM64_SLICE_OFFSET:#x} size={ARM64_SLICE_SIZE:#x}; blob at {ARM64_CODE_VA:#x} file={arm64_file_off:#x}")
    print(f"  arm64 ctrl : {ARM64_FUNC_VA:#x}: original_first4={arm64_original.hex()} -> {arm64_branch:#010x} (B {arm64_branch_delta:+#x})")
    print(f"  rehash     : {report}")
    print(f"  arm64 hash : {arm64_report}")
    print(f"  verify     : {[(x.get('hash'), x.get('valid_slots'), x.get('total_slots'), x.get('cdhash_sha256')) for x in verification]}")
    print(f"  arm64 verify: {[(x.get('hash'), x.get('valid_slots'), x.get('total_slots')) for x in arm64_verification]}")
    print(f"  output     : {args.output} ({len(out)} bytes, sha256={result})")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except PatchError as exc:
        raise SystemExit(f"patch failed: {exc}")
