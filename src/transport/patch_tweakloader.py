#!/usr/bin/env python3
"""Replace the embedded arm64e __TEXT,__SBTweak slot in TweakLoader.dylib.

This is an offline binary transport tool.  It does not execute, inject, or
deploy anything.  The outer 34306 TweakLoader.dylib is a fat arm64 + arm64e
dylib.  Its arm64e constructor saves the bytes of __TEXT,__SBTweak to
/tmp/actual.dylib and loads them through its dyld library-validation bypass.

The replacement is deliberately in-place:

* only the arm64e slice is changed; the arm64 slice remains byte-identical;
* the new dylib must be a thin arm64e MH_DYLIB or a fat file containing one;
* it must fit in the original 78,992-byte slot and is zero-padded;
* section size/flags/alignment, later section offsets, fat arch sizes and
  LC_CODE_SIGNATURE are not resized or moved;
* the outer hash-only CodeDirectories are updated in place so their page
  hashes match the patched bytes again.  There is no CMS blob to re-sign in
  the known base.  This is not an Apple-trusted signature.

Only the Python standard library is used.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import os
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any

EXPECTED_BASE_SHA256 = "5d88db48f34a971f2941000e27e05cf110f9f0b43bbe2a7e93ee8dcce3ff4dee"
DEFAULT_BASE = Path(__file__).resolve().parents[2] / "vendor" / "tweakloader" / "TweakLoader.dylib"

# Fat headers are conventionally big-endian.
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA
MACHO_MAGIC_64 = 0xFEEDFACF

CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64E = 0x00000002
CPU_SUBTYPE_LOW_MASK = 0x00FFFFFF
MH_DYLIB = 6

LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
SECTION_TYPE_MASK = 0x000000FF
SECTION_TYPE_ZEROFILL = 0x1

CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_BLOBWRAPPER = 0xFADE0B01  # CMS wrapper when present

HASH_ALGORITHMS = {
    1: "sha1",
    2: "sha256",
    4: "sha384",
    5: "sha512",
}


class PatchError(RuntimeError):
    """User-facing validation or patch error."""


@dataclasses.dataclass(frozen=True)
class MachSlice:
    index: int
    offset: int
    size: int
    align_power: int
    cputype: int
    cpusubtype: int
    is_fat: bool


@dataclasses.dataclass(frozen=True)
class MachIdent:
    cputype: int
    cpusubtype: int
    filetype: int
    ncmds: int
    sizeofcmds: int
    flags: int


@dataclasses.dataclass(frozen=True)
class Section:
    segname: str
    sectname: str
    offset: int
    size: int
    addr: int
    align_power: int
    flags: int
    reloff: int
    nreloc: int


@dataclasses.dataclass(frozen=True)
class OuterLayout:
    arch: MachSlice
    section: Section
    sig_offset: int
    sig_size: int
    ncmds: int
    sizeofcmds: int
    crypt_offset: int
    crypt_size: int
    crypt_id: int


@dataclasses.dataclass(frozen=True)
class CodeDirectory:
    blob_offset: int
    blob_length: int
    blob_type: int
    version: int
    flags: int
    identifier: str
    hash_offset: int
    hash_name: str
    hash_size: int
    hash_type: int
    page_size: int
    page_size_power: int
    n_special_slots: int
    n_code_slots: int
    code_limit: int
    cdhash_sha256: str


def sha256_hex(data: bytes | bytearray | memoryview) -> str:
    return hashlib.sha256(data).hexdigest()


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _read_machine(data: bytes, offset: int, size: int, label: str) -> MachIdent:
    if size < 32 or offset < 0 or offset + size > len(data):
        raise PatchError(f"{label}: truncated or out-of-range Mach-O slice")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack_from(
        "<IiiIIIII", data, offset
    )
    if magic != MACHO_MAGIC_64:
        raise PatchError(f"{label}: not a little-endian 64-bit Mach-O (magic={magic:#x})")
    if sizeofcmds > size - 32:
        raise PatchError(f"{label}: sizeofcmds exceeds slice bounds")
    if ncmds < 0 or sizeofcmds < 0:
        raise PatchError(f"{label}: invalid load-command counts")
    return MachIdent(cputype, cpusubtype & 0xFFFFFFFF, filetype, ncmds, sizeofcmds, flags)


def _is_arm64e(ident: MachIdent) -> bool:
    return ident.cputype == CPU_TYPE_ARM64 and (ident.cpusubtype & CPU_SUBTYPE_LOW_MASK) == CPU_SUBTYPE_ARM64E


def parse_container(data: bytes, label: str) -> tuple[bool, list[MachSlice]]:
    """Return (is_fat, slices). Thin inputs become a one-element slice list."""
    if len(data) < 8:
        raise PatchError(f"{label}: file is too short to be Mach-O or fat Mach-O")
    be_magic = struct.unpack_from(">I", data, 0)[0]
    fat_info: tuple[str, bool] | None = None
    if be_magic == FAT_MAGIC:
        fat_info = (">", False)
    elif be_magic == FAT_CIGAM:
        fat_info = ("<", False)
    elif be_magic == FAT_MAGIC_64:
        fat_info = (">", True)
    elif be_magic == FAT_CIGAM_64:
        fat_info = ("<", True)
    if fat_info is None:
        ident = _read_machine(data, 0, len(data), label)
        return False, [MachSlice(0, 0, len(data), 0, ident.cputype, ident.cpusubtype, False)]

    endian, is64 = fat_info
    nfat = struct.unpack_from(endian + "I", data, 4)[0]
    if nfat == 0 or nfat > 64:
        raise PatchError(f"{label}: unreasonable fat arch count {nfat}")
    entry_size = 32 if is64 else 20
    table_end = 8 + nfat * entry_size
    if table_end > len(data):
        raise PatchError(f"{label}: fat arch table exceeds file")
    slices: list[MachSlice] = []
    for index in range(nfat):
        pos = 8 + index * entry_size
        if is64:
            cputype, cpusubtype, offset, size, align, _reserved = struct.unpack_from(endian + "IIQQII", data, pos)
        else:
            cputype, cpusubtype, offset, size, align = struct.unpack_from(endian + "IIIII", data, pos)
        if offset < table_end or size < 32 or offset + size > len(data):
            raise PatchError(f"{label}: fat arch[{index}] has invalid bounds ({offset:#x}+{size:#x})")
        if align > 20:
            raise PatchError(f"{label}: fat arch[{index}] has unreasonable alignment 2^{align}")
        if (offset & ((1 << align) - 1)) != 0:
            raise PatchError(f"{label}: fat arch[{index}] is not aligned to 2^{align}")
        ident = _read_machine(data, offset, size, f"{label} fat arch[{index}]")
        if ident.cputype != cputype or ident.cpusubtype != cpusubtype:
            raise PatchError(f"{label}: fat arch[{index}] table/header CPU mismatch")
        slices.append(MachSlice(index, offset, size, align, cputype, cpusubtype, True))
    return True, slices


def select_input_arm64e(data: bytes, label: str) -> tuple[MachSlice, MachIdent]:
    is_fat, slices = parse_container(data, label)
    candidates: list[tuple[MachSlice, MachIdent]] = []
    for item in slices:
        ident = _read_machine(data, item.offset, item.size, f"{label} slice[{item.index}]")
        if _is_arm64e(ident):
            candidates.append((item, ident))
    if not candidates:
        found = ", ".join(f"[{s.index}] cputype={s.cputype:#x} cpusubtype={s.cpusubtype:#x}" for s in slices)
        raise PatchError(f"{label}: no arm64e slice found ({found})")
    item, ident = candidates[0]
    if ident.filetype != MH_DYLIB:
        raise PatchError(f"{label}: selected arm64e slice is not MH_DYLIB (filetype={ident.filetype})")
    return item, ident


def parse_outer_layout(base: bytes) -> OuterLayout:
    _is_fat, slices = parse_container(base, "base")
    target: tuple[MachSlice, MachIdent] | None = None
    for item in slices:
        ident = _read_machine(base, item.offset, item.size, f"base slice[{item.index}]")
        if _is_arm64e(ident):
            if ident.filetype != MH_DYLIB:
                raise PatchError(f"base slice[{item.index}]: arm64e slice is not MH_DYLIB")
            target = (item, ident)
            break
    if target is None:
        raise PatchError("base: no arm64e slice found")
    item, ident = target
    cursor = item.offset + 32
    commands_end = cursor + ident.sizeofcmds
    if commands_end > item.offset + item.size:
        raise PatchError("base: load commands exceed arm64e slice")
    section: Section | None = None
    sig: tuple[int, int] | None = None
    encryption: tuple[int, int, int] | None = None
    for command_index in range(ident.ncmds):
        if cursor + 8 > commands_end:
            raise PatchError(f"base: load command {command_index} header is truncated")
        cmd, cmdsize = struct.unpack_from("<II", base, cursor)
        if cmdsize < 8 or cursor + cmdsize > commands_end:
            raise PatchError(f"base: load command {command_index} has invalid cmdsize {cmdsize}")
        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise PatchError("base: truncated LC_SEGMENT_64")
            segname_raw = base[cursor + 8 : cursor + 24]
            segname = segname_raw.split(b"\0", 1)[0].decode("ascii", "replace")
            nsects = _u32(base, cursor + 64)
            if 72 + nsects * 80 > cmdsize:
                raise PatchError(f"base: segment {segname} section table exceeds command size")
            section_cursor = cursor + 72
            for _ in range(nsects):
                sectname = base[section_cursor : section_cursor + 16].split(b"\0", 1)[0].decode("ascii", "replace")
                section_segname = base[section_cursor + 16 : section_cursor + 32].split(b"\0", 1)[0].decode(
                    "ascii", "replace"
                )
                addr, size, offset, align_power, reloff, nreloc, flags = struct.unpack_from(
                    "<QQIIIII", base, section_cursor + 32
                )
                if section_segname == "__TEXT" and sectname == "__SBTweak":
                    if section is not None:
                        raise PatchError("base: multiple __TEXT,__SBTweak sections in arm64e slice")
                    if offset == 0 or size == 0 or offset + size > item.size:
                        raise PatchError("base: __SBTweak has invalid file bounds")
                    if (flags & SECTION_TYPE_MASK) == SECTION_TYPE_ZEROFILL:
                        raise PatchError("base: __SBTweak unexpectedly has zerofill type")
                    section = Section(
                        section_segname, sectname, offset, size, addr, align_power, flags, reloff, nreloc
                    )
                section_cursor += 80
        elif cmd == LC_CODE_SIGNATURE:
            if cmdsize < 16:
                raise PatchError("base: truncated LC_CODE_SIGNATURE")
            dataoff, datasize = struct.unpack_from("<II", base, cursor + 8)
            if sig is not None:
                raise PatchError("base: multiple LC_CODE_SIGNATURE commands in arm64e slice")
            if dataoff == 0 or datasize == 0 or dataoff + datasize > item.size:
                raise PatchError("base: LC_CODE_SIGNATURE has invalid bounds")
            sig = (dataoff, datasize)
        elif cmd == 0x2C:  # LC_ENCRYPTION_INFO_64
            if cmdsize < 24:
                raise PatchError("base: truncated LC_ENCRYPTION_INFO_64")
            cryptoff, cryptsize, cryptid, _pad = struct.unpack_from("<IIII", base, cursor + 8)
            if encryption is not None:
                raise PatchError("base: multiple LC_ENCRYPTION_INFO_64 commands in arm64e slice")
            encryption = (cryptoff, cryptsize, cryptid)
        cursor += cmdsize
    if cursor != commands_end:
        raise PatchError(f"base: load commands ended at {cursor:#x}, expected {commands_end:#x}")
    if section is None:
        raise PatchError("base: __TEXT,__SBTweak not found in arm64e slice")
    if sig is None:
        raise PatchError("base: arm64e slice has no LC_CODE_SIGNATURE")
    if section.offset + section.size > sig[0]:
        raise PatchError("base: __SBTweak unexpectedly overlaps the code-signature area")
    if encryption is None:
        crypt_offset, crypt_size, crypt_id = 0, 0, 0
    else:
        crypt_offset, crypt_size, crypt_id = encryption
        if crypt_id != 0:
            raise PatchError(f"base: arm64e slice is encrypted (cryptid={crypt_id}); cannot patch ciphertext in place")
    return OuterLayout(
        item, section, sig[0], sig[1], ident.ncmds, ident.sizeofcmds, crypt_offset, crypt_size, crypt_id
    )


def _read_code_directories(slice_data: bytes, sig_offset: int, sig_size: int) -> tuple[list[CodeDirectory], bool]:
    """Parse the embedded SuperBlob. Returns (code_directories, has_cms_wrapper)."""
    if sig_offset + sig_size > len(slice_data):
        raise PatchError("signature range is outside slice")
    blob = slice_data[sig_offset : sig_offset + sig_size]
    if len(blob) < 12:
        raise PatchError("code signature SuperBlob is truncated")
    magic, declared_length, count = struct.unpack_from(">III", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise PatchError(f"unsupported code signature magic {magic:#x}")
    if declared_length < 12 + count * 8 or declared_length > len(blob):
        raise PatchError("code signature SuperBlob has invalid declared length")
    code_directories: list[CodeDirectory] = []
    has_cms = False
    index_table_end = 12 + count * 8
    for index in range(count):
        blob_type, blob_offset = struct.unpack_from(">II", blob, 12 + index * 8)
        if blob_offset < index_table_end or blob_offset + 8 > declared_length:
            raise PatchError(f"signature blob[{index}] offset is out of bounds")
        blob_magic, blob_length = struct.unpack_from(">II", blob, blob_offset)
        if blob_length < 8 or blob_offset + blob_length > declared_length:
            raise PatchError(f"signature blob[{index}] length is out of bounds")
        if blob_magic == CSMAGIC_BLOBWRAPPER:
            has_cms = True
            continue
        if blob_magic != CSMAGIC_CODEDIRECTORY:
            continue
        cd = blob[blob_offset : blob_offset + blob_length]
        if len(cd) < 44:
            raise PatchError(f"CodeDirectory blob[{index}] is truncated")
        (
            cd_magic,
            cd_length,
            version,
            flags,
            hash_offset,
            ident_offset,
            n_special,
            n_code,
            code_limit,
            hash_size,
            hash_type,
            _platform,
            page_size_power,
            _spare2,
        ) = struct.unpack_from(">IIIIIIIIIBBBBI", cd, 0)
        if cd_magic != CSMAGIC_CODEDIRECTORY or cd_length != blob_length:
            raise PatchError(f"CodeDirectory blob[{index}] header mismatch")
        if ident_offset >= len(cd) or hash_offset >= len(cd):
            raise PatchError(f"CodeDirectory blob[{index}] offsets are out of bounds")
        ident_end = cd.find(b"\0", ident_offset)
        if ident_end < 0:
            raise PatchError(f"CodeDirectory blob[{index}] identifier is not NUL-terminated")
        identifier = cd[ident_offset:ident_end].decode("utf-8", "replace")
        if hash_type not in HASH_ALGORITHMS:
            raise PatchError(f"CodeDirectory blob[{index}] uses unsupported hashType {hash_type}")
        hash_name = HASH_ALGORITHMS[hash_type]
        expected_digest_size = hashlib.new(hash_name).digest_size
        if hash_size != expected_digest_size:
            raise PatchError(
                f"CodeDirectory blob[{index}] hashSize={hash_size} does not match {hash_name} ({expected_digest_size})"
            )
        if page_size_power > 30:
            raise PatchError(f"CodeDirectory blob[{index}] pageSize exponent is unreasonable")
        page_size = 1 << page_size_power
        if n_special < 0 or n_code <= 0 or n_special * hash_size > hash_offset:
            raise PatchError(f"CodeDirectory blob[{index}] special-slot layout is invalid")
        if hash_offset + n_code * hash_size > len(cd):
            raise PatchError(f"CodeDirectory blob[{index}] code slots exceed blob")
        if code_limit <= 0 or code_limit > len(slice_data):
            raise PatchError(f"CodeDirectory blob[{index}] codeLimit is outside slice")
        expected_slots = (code_limit + page_size - 1) // page_size
        if n_code != expected_slots:
            raise PatchError(
                f"CodeDirectory blob[{index}] has {n_code} code slots, expected {expected_slots} from codeLimit"
            )
        code_directories.append(
            CodeDirectory(
                blob_offset=blob_offset,
                blob_length=blob_length,
                blob_type=blob_type,
                version=version,
                flags=flags,
                identifier=identifier,
                hash_offset=hash_offset,
                hash_name=hash_name,
                hash_size=hash_size,
                hash_type=hash_type,
                page_size=page_size,
                page_size_power=page_size_power,
                n_special_slots=n_special,
                n_code_slots=n_code,
                code_limit=code_limit,
                cdhash_sha256=hashlib.sha256(cd).hexdigest(),
            )
        )
    if not code_directories:
        raise PatchError("code signature contains no supported CodeDirectory")
    return code_directories, has_cms


def verify_code_directories(slice_data: bytes, sig_offset: int, sig_size: int) -> list[dict[str, Any]]:
    directories, has_cms = _read_code_directories(slice_data, sig_offset, sig_size)
    results: list[dict[str, Any]] = []
    for cd in directories:
        cd_blob = slice_data[sig_offset + cd.blob_offset : sig_offset + cd.blob_offset + cd.blob_length]
        valid = 0
        bad_pages: list[int] = []
        for page_index in range(cd.n_code_slots):
            start = page_index * cd.page_size
            end = min(start + cd.page_size, cd.code_limit)
            actual = hashlib.new(cd.hash_name, slice_data[start:end]).digest()
            slot_pos = cd.hash_offset + page_index * cd.hash_size
            expected = cd_blob[slot_pos : slot_pos + cd.hash_size]
            if actual == expected:
                valid += 1
            else:
                bad_pages.append(page_index)
        results.append(
            {
                "blob_type": f"0x{cd.blob_type:x}",
                "hash": cd.hash_name,
                "flags": f"0x{cd.flags:x}",
                "identifier": cd.identifier,
                "code_limit": cd.code_limit,
                "total_slots": cd.n_code_slots,
                "valid_slots": valid,
                "bad_pages": bad_pages,
                "cdhash_sha256": cd.cdhash_sha256,
                "has_cms": has_cms,
            }
        )
    return results


def _fmt_verification(items: list[dict[str, Any]]) -> str:
    return "; ".join(
        f"{item['hash']} {item['valid_slots']}/{item['total_slots']} valid"
        + (f" bad_pages={item['bad_pages']}" if item["bad_pages"] else "")
        for item in items
    )


def repair_code_directories(output: bytearray, layout: OuterLayout) -> dict[str, Any]:
    """Recompute page hashes of all hash-only CodeDirectories in the arm64e slice.

    This is an in-place update: it does not resize the superblob, move any
    signature bytes, or create a CMS signature.
    """
    arch = layout.arch
    slice_data = bytes(output[arch.offset : arch.offset + arch.size])
    directories, has_cms = _read_code_directories(slice_data, layout.sig_offset, layout.sig_size)
    if has_cms:
        raise PatchError("outer signature contains a CMS/BLOBWRAPPER; in-place hash repair cannot re-sign CMS")
    if len(directories) == 0:
        raise PatchError("outer signature has no supported CodeDirectory")
    before = verify_code_directories(slice_data, layout.sig_offset, layout.sig_size)
    changed_slots = 0
    changed_by: dict[str, int] = {}
    for cd in directories:
        changed_here = 0
        for page_index in range(cd.n_code_slots):
            page_start = arch.offset + page_index * cd.page_size
            page_end = arch.offset + min((page_index + 1) * cd.page_size, cd.code_limit)
            digest = hashlib.new(cd.hash_name, output[page_start:page_end]).digest()
            digest_pos = arch.offset + layout.sig_offset + cd.blob_offset + cd.hash_offset + page_index * cd.hash_size
            if bytes(output[digest_pos : digest_pos + cd.hash_size]) != digest:
                output[digest_pos : digest_pos + cd.hash_size] = digest
                changed_slots += 1
                changed_here += 1
        changed_by[cd.hash_name] = changed_here
    after_data = bytes(output[arch.offset : arch.offset + arch.size])
    after = verify_code_directories(after_data, layout.sig_offset, layout.sig_size)
    return {"before_repair": before, "after_repair": after, "changed_slots": changed_slots, "changed_by": changed_by}


def patch_bytes(
    base: bytes,
    input_data: bytes,
    *,
    rehash_code_directories: bool = True,
    allow_unexpected_base: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    base_sha = sha256_hex(base)
    if not allow_unexpected_base and base_sha != EXPECTED_BASE_SHA256:
        raise PatchError(
            f"base SHA-256 is {base_sha}, expected {EXPECTED_BASE_SHA256}; refusing an unknown outer binary"
        )
    layout = parse_outer_layout(base)
    input_slice, input_ident = select_input_arm64e(input_data, "input")
    embedded = input_data[input_slice.offset : input_slice.offset + input_slice.size]
    capacity = layout.section.size
    if len(embedded) > capacity:
        raise PatchError(
            f"input arm64e slice is too large: {len(embedded)} bytes ({len(embedded):#x}) > "
            f"__SBTweak capacity {capacity} bytes ({capacity:#x}); excess {len(embedded) - capacity} bytes"
        )
    padding = capacity - len(embedded)
    global_section_offset = layout.arch.offset + layout.section.offset
    global_section_end = global_section_offset + capacity
    before_sig = verify_code_directories(
        base[layout.arch.offset : layout.arch.offset + layout.arch.size], layout.sig_offset, layout.sig_size
    )
    output = bytearray(base)
    output[global_section_offset:global_section_end] = embedded + bytes(padding)
    changed_bytes = sum(left != right for left, right in zip(base, output))
    signature_report: dict[str, Any]
    if rehash_code_directories:
        signature_report = repair_code_directories(output, layout)
    else:
        after_data = bytes(output[layout.arch.offset : layout.arch.offset + layout.arch.size])
        signature_report = {
            "before_repair": None,
            "after_repair": verify_code_directories(after_data, layout.sig_offset, layout.sig_size),
            "changed_slots": 0,
            "changed_by": {},
            "skipped": True,
        }
    output_bytes = bytes(output)
    total_changed = sum(left != right for left, right in zip(base, output_bytes))
    info: dict[str, Any] = {
        "base_sha256": base_sha,
        "output_sha256": sha256_hex(output_bytes),
        "output_size": len(output_bytes),
        "input_sha256": sha256_hex(input_data),
        "input_container": "fat" if input_slice.is_fat else "thin",
        "input_arch_index": input_slice.index,
        "input_arch_offset": input_slice.offset,
        "input_arch_size": input_slice.size,
        "input_cputype": f"0x{input_ident.cputype:x}",
        "input_cpusubtype": f"0x{input_ident.cpusubtype:08x}",
        "input_filetype": input_ident.filetype,
        "input_embedded_sha256": sha256_hex(embedded),
        "input_embedded_size": len(embedded),
        "padding_bytes": padding,
        "capacity": capacity,
        "outer_arch_index": layout.arch.index,
        "outer_arch_offset": layout.arch.offset,
        "outer_arch_size": layout.arch.size,
        "outer_arch_cpusubtype": f"0x{layout.arch.cpusubtype:08x}",
        "outer_ncmds": layout.ncmds,
        "outer_sizeofcmds": layout.sizeofcmds,
        "outer_crypt_offset": layout.crypt_offset,
        "outer_crypt_size": layout.crypt_size,
        "outer_crypt_id": layout.crypt_id,
        "section_offset": layout.section.offset,
        "section_size": layout.section.size,
        "section_align_power": layout.section.align_power,
        "section_flags": f"0x{layout.section.flags:x}",
        "section_global_offset": global_section_offset,
        "section_global_end": global_section_end,
        "signature_offset_in_slice": layout.sig_offset,
        "signature_size": layout.sig_size,
        "signature_global_offset": layout.arch.offset + layout.sig_offset,
        "code_directories_before": before_sig,
        "rehash_requested": rehash_code_directories,
        "changed_bytes_in_section": changed_bytes,
        "changed_bytes_total": total_changed,
        "signature": signature_report,
    }
    return output_bytes, info


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def print_report(info: dict[str, Any], base_path: Path, input_path: Path, output_path: Path) -> None:
    print("Coruna TweakLoader embedded __SBTweak patcher (offline, arm64e only)")
    print(f"base   : {base_path}")
    print(f"         sha256={info['base_sha256']} bytes={info['output_size']}")
    print(f"input  : {input_path}")
    print(
        f"         sha256={info['input_sha256']} container={info['input_container']} "
        f"arch[{info['input_arch_index']}] cputype={info['input_cputype']} "
        f"cpusubtype={info['input_cpusubtype']} filetype={info['input_filetype']}"
    )
    print(
        f"target : outer arch[{info['outer_arch_index']}] slice={info['outer_arch_offset']:#x}+"
        f"{info['outer_arch_size']:#x} cpusubtype={info['outer_arch_cpusubtype']} ncmds={info['outer_ncmds']}"
    )
    print(
        f"         encryption: cryptoff={info['outer_crypt_offset']:#x} cryptsize={info['outer_crypt_size']:#x} "
        f"cryptid={info['outer_crypt_id']} (0 = not encrypted)"
    )
    print(
        f"section: __TEXT,__SBTweak slice_off={info['section_offset']:#x} size={info['section_size']} "
        f"({info['section_size']:#x}) global={info['section_global_offset']:#x}..{info['section_global_end']:#x} "
        f"align=2^{info['section_align_power']} flags={info['section_flags']}"
    )
    print(
        f"patch  : embedded={info['input_embedded_size']} bytes ({info['input_embedded_size']:#x}) "
        f"zero_padding={info['padding_bytes']} bytes; section metadata unchanged"
    )
    before = info["code_directories_before"]
    sig = info["signature"]
    flags = ", ".join(sorted({item["flags"] for item in before}))
    cms = any(item["has_cms"] for item in before)
    print(
        f"outer signature before: {_fmt_verification(before)}; CD flags={flags}; "
        f"CMS={'yes' if cms else 'no'}; count={len(before)}"
    )
    if sig.get("skipped"):
        print(f"signature repair SKIPPED through --no-rehash; now: {_fmt_verification(sig['after_repair'])}")
    else:
        print(f"signature before repair: {_fmt_verification(sig['before_repair'])}")
        print(
            f"signature after repair : {_fmt_verification(sig['after_repair'])}; "
            f"changed_slots={sig['changed_slots']} {sig['changed_by']}"
        )
    print(f"output : {output_path}")
    print(
        f"         sha256={info['output_sha256']} bytes={info['output_size']} "
        f"changed_bytes_before_rehash={info['changed_bytes_in_section']} changed_bytes_total={info['changed_bytes_total']}"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Replace arm64e __TEXT,__SBTweak inside the 34306 fat TweakLoader.dylib "
            "with a thin/fat arm64e MH_DYLIB; zero-pad to the original slot and "
            "repair the outer hash-only CodeDirectories in place."
        )
    )
    parser.add_argument("--base", type=Path, default=DEFAULT_BASE, help="original 1,422,256-byte fat TweakLoader.dylib")
    parser.add_argument("--input", type=Path, required=True, help="custom thin arm64e MH_DYLIB, or fat Mach-O with arm64e slice")
    parser.add_argument("--output", type=Path, required=True, help="patched outer fat dylib to write")
    parser.add_argument(
        "--no-rehash",
        action="store_true",
        help="diagnostic only: leave the outer CodeDirectory page hashes stale (outer page verification will fail)",
    )
    parser.add_argument(
        "--allow-unexpected-base",
        action="store_true",
        help="disable the pinned SHA-256 check for --base (only for a different known TweakLoader build)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    base_path: Path = args.base
    input_path: Path = args.input
    output_path: Path = args.output
    try:
        base_resolved = base_path.resolve()
        input_resolved = input_path.resolve()
        output_resolved = output_path.resolve()
        if output_resolved in (base_resolved, input_resolved):
            raise PatchError("--output must not overwrite --base or --input")
        if not base_path.is_file():
            raise PatchError(f"base file not found: {base_path}")
        if not input_path.is_file():
            raise PatchError(f"input file not found: {input_path}")
        base = base_path.read_bytes()
        input_data = input_path.read_bytes()
        output, info = patch_bytes(
            base,
            input_data,
            rehash_code_directories=not args.no_rehash,
            allow_unexpected_base=args.allow_unexpected_base,
        )
        _write_atomic(output_resolved, output)
        print_report(info, base_path, input_path, output_path)
        return 0
    except PatchError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
