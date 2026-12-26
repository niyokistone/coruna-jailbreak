#!/usr/bin/env python3
"""Offline structural tests for patch_tweakloader.py.

The placeholder files are deliberately non-executable header-only Mach-O test
fixtures.  Nothing in this test suite runs on or talks to an iPhone.
"""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any

import lief

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import patch_tweakloader as pt  # noqa: E402

BASE_PATH = ROOT / "vendor" / "tweakloader" / "TweakLoader.dylib"
OUT = HERE / "test-output"
SBTWEAK_SHA256 = "d7bcd6d53751ca9e22f7b59dbadbfc5a46e787f52592076f53b62401298744ca"
RESULTS: dict[str, Any] = {}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_placeholder(cpusubtype: int, total_size: int, marker: bytes, fill: int | None = None) -> bytes:
    """Header-only arm64 MH_DYLIB fixture (ncmds=0); NOT runnable code."""
    if total_size < 32 or len(marker) > total_size - 32:
        raise ValueError("bad placeholder size")
    signed_subtype = cpusubtype - (1 << 32) if cpusubtype >= (1 << 31) else cpusubtype
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, signed_subtype, 6, 0, 0, 0x100085, 0)
    tail_len = total_size - 32
    if fill is None:
        tail = (marker + b"\0" * tail_len)[:tail_len]
    else:
        tail = (marker + bytes((i * 131 + 17) & 0xFF for i in range(tail_len)))[:tail_len]
        assert len(tail) == tail_len
        if fill is not None and len(marker) == 0:
            tail = bytes([fill]) * tail_len
    return header + tail


def make_synthetic_fat(arm64_slice: bytes, arm64e_slice: bytes) -> bytes:
    offset0 = 0x4000
    offset1 = 0x8000
    total = offset1 + len(arm64e_slice)
    buf = bytearray(total)
    struct.pack_into(">II", buf, 0, pt.FAT_MAGIC, 2)
    struct.pack_into(">IIIII", buf, 8, pt.CPU_TYPE_ARM64, 0, offset0, len(arm64_slice), 14)
    struct.pack_into(
        ">IIIII", buf, 28, pt.CPU_TYPE_ARM64, 0x80000002, offset1, len(arm64e_slice), 14
    )
    buf[offset0 : offset0 + len(arm64_slice)] = arm64_slice
    buf[offset1 : offset1 + len(arm64e_slice)] = arm64e_slice
    return bytes(buf)


def run_cli(input_path: Path, output_path: Path, base_path: Path = BASE_PATH) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-X",
            "utf8",
            str(HERE / "patch_tweakloader.py"),
            "--base",
            str(base_path),
            "--input",
            str(input_path),
            "--output",
            str(output_path),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(ROOT),
        timeout=30,
    )


def signature_slot_ranges(base: bytes, layout: pt.OuterLayout) -> list[tuple[int, int]]:
    slice_data = base[layout.arch.offset : layout.arch.offset + layout.arch.size]
    cds, _ = pt._read_code_directories(slice_data, layout.sig_offset, layout.sig_size)
    ranges: list[tuple[int, int]] = []
    for cd in cds:
        for page_index in range(cd.n_code_slots):
            start = layout.arch.offset + layout.sig_offset + cd.blob_offset + cd.hash_offset + page_index * cd.hash_size
            ranges.append((start, start + cd.hash_size))
    return ranges


def diff_offsets(left: bytes, right: bytes) -> list[int]:
    assert len(left) == len(right)
    return [index for index, (a, b) in enumerate(zip(left, right)) if a != b]


def lief_summary(path: Path) -> list[dict[str, Any]]:
    parsed = lief.MachO.parse(str(path))
    assert parsed is not None and len(parsed) == 2
    slices = list(parsed)
    summary: list[dict[str, Any]] = []
    for index, binary in enumerate(slices):
        header = binary.header
        sections = {
            section.name: {"offset": int(section.offset), "size": int(section.size)}
            for section in binary.sections
            if section.name in ("__SBTweak", "__CMTweak", "__KExploit")
        }
        summary.append(
            {
                "index": index,
                "cpu_type": str(header.cpu_type),
                "cpu_subtype": int(header.cpu_subtype),
                "file_type": str(header.file_type),
                "nb_cmds": int(header.nb_cmds),
                "has_code_signature": bool(binary.has_code_signature),
                "sections": sections,
            }
        )
    return summary


class PatchTweakLoaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        OUT.mkdir(parents=True, exist_ok=True)
        cls.base = BASE_PATH.read_bytes()
        cls.layout = pt.parse_outer_layout(cls.base)
        cls.original_sbtweak = cls.base[
            cls.layout.arch.offset + cls.layout.section.offset :
            cls.layout.arch.offset + cls.layout.section.offset + cls.layout.section.size
        ]
        cls.original_path = OUT / "original_sbtweak_arm64e.dylib"
        cls.original_path.write_bytes(cls.original_sbtweak)
        RESULTS["base"] = {
            "path": str(BASE_PATH),
            "size": len(cls.base),
            "sha256": sha(cls.base),
            "fat_slices": [
                {
                    "index": s.index,
                    "offset": hex(s.offset),
                    "size": s.size,
                    "cpusubtype": hex(s.cpusubtype),
                    "align": f"2^{s.align_power}",
                }
                for s in pt.parse_container(cls.base, "base")[1]
            ],
            "target": {
                "arch_index": cls.layout.arch.index,
                "arch_offset": hex(cls.layout.arch.offset),
                "arch_size": hex(cls.layout.arch.size),
                "section_offset": hex(cls.layout.section.offset),
                "section_size": cls.layout.section.size,
                "section_size_hex": hex(cls.layout.section.size),
                "section_addr": hex(cls.layout.section.addr),
                "section_global_start": hex(cls.layout.arch.offset + cls.layout.section.offset),
                "section_global_end": hex(cls.layout.arch.offset + cls.layout.section.offset + cls.layout.section.size),
                "section_align_power": cls.layout.section.align_power,
                "section_flags": hex(cls.layout.section.flags),
                "signature_offset": hex(cls.layout.sig_offset),
                "signature_size": hex(cls.layout.sig_size),
                "ncmds": cls.layout.ncmds,
                "crypt_offset": hex(cls.layout.crypt_offset),
                "crypt_size": hex(cls.layout.crypt_size),
                "crypt_id": cls.layout.crypt_id,
            },
            "original_embedded": {
                "sha256": sha(cls.original_sbtweak),
                "size": len(cls.original_sbtweak),
            },
            "outer_signature_before": pt.verify_code_directories(
                cls.base[cls.layout.arch.offset : cls.layout.arch.offset + cls.layout.arch.size],
                cls.layout.sig_offset,
                cls.layout.sig_size,
            ),
        }

    @classmethod
    def tearDownClass(cls) -> None:
        RESULTS["vendor_unchanged_after_tests"] = sha(BASE_PATH.read_bytes()) == pt.EXPECTED_BASE_SHA256
        (OUT / "test_summary.json").write_text(json.dumps(RESULTS, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def test_00_layout_and_original_signature(self) -> None:
        self.assertEqual(sha(self.base), pt.EXPECTED_BASE_SHA256)
        self.assertEqual(len(self.base), 1_422_256)
        is_fat, slices = pt.parse_container(self.base, "base")
        self.assertTrue(is_fat)
        self.assertEqual([(s.index, s.offset, s.size, s.align_power, s.cpusubtype) for s in slices], [
            (0, 0x4000, 701_248, 14, 0),
            (1, 0xB0000, 701_360, 14, 0x80000002),
        ])
        self.assertEqual(self.layout.arch.index, 1)
        self.assertEqual(self.layout.section.offset, 0x527F)
        self.assertEqual(self.layout.section.size, 78_992)
        self.assertEqual(self.layout.section.align_power, 0)
        self.assertEqual(self.layout.section.flags, 0)
        self.assertEqual(self.layout.sig_offset, 0xA8F30)
        self.assertEqual(self.layout.sig_size, 0x2480)
        self.assertEqual(self.layout.ncmds, 20)
        self.assertEqual(self.layout.sizeofcmds, 0x710)
        self.assertEqual((self.layout.crypt_offset, self.layout.crypt_size, self.layout.crypt_id), (0x4000, 0xA0000, 0))
        self.assertEqual(len(self.original_sbtweak), 78_992)
        self.assertEqual(sha(self.original_sbtweak), SBTWEAK_SHA256)
        self.assertEqual(self.original_sbtweak[:4], b"\xcf\xfa\xed\xfe")
        signature = self.base[self.layout.arch.offset : self.layout.arch.offset + self.layout.arch.size]
        verified = pt.verify_code_directories(signature, self.layout.sig_offset, self.layout.sig_size)
        self.assertEqual(len(verified), 2)
        self.assertEqual([(v["hash"], v["valid_slots"], v["total_slots"], v["flags"], v["has_cms"]) for v in verified], [
            ("sha1", 169, 169, "0x0", False),
            ("sha256", 169, 169, "0x0", False),
        ])

    def test_01_roundtrip_original_section_is_byte_identical(self) -> None:
        output_path = OUT / "roundtrip_original_outer.dylib"
        result = run_cli(self.original_path, output_path)
        self.assertEqual(result.returncode, 0, result.stderr)
        (OUT / "cli_roundtrip.log").write_text(result.stdout, encoding="utf-8")
        patched = output_path.read_bytes()
        self.assertEqual(patched, self.base)
        self.assertEqual(sha(patched), pt.EXPECTED_BASE_SHA256)
        self.assertIn("changed_slots=0", result.stdout)
        self.assertIn("zero_padding=0 bytes", result.stdout)
        _, info = pt.patch_bytes(self.base, self.original_sbtweak)
        self.assertEqual(info["signature"]["changed_slots"], 0)
        self.assertEqual(info["changed_bytes_total"], 0)
        RESULTS["roundtrip_original"] = {
            "output": str(output_path),
            "sha256": sha(patched),
            "bytes": len(patched),
            "byte_identical_to_vendor": patched == self.base,
            "changed_slots": info["signature"]["changed_slots"],
        }

    def test_02_same_size_placeholder_repairs_signature(self) -> None:
        placeholder = make_placeholder(0x80000002, 78_992, b"RLX-SAME-SIZE-PLACEHOLDER", fill=0xA5)
        placeholder_path = OUT / "placeholder_same_size.dylib"
        placeholder_path.write_bytes(placeholder)
        output_path = OUT / "patched_placeholder_same_size.dylib"
        result = run_cli(placeholder_path, output_path)
        self.assertEqual(result.returncode, 0, result.stderr)
        (OUT / "cli_same_size.log").write_text(result.stdout, encoding="utf-8")
        patched = output_path.read_bytes()
        self.assertEqual(len(patched), len(self.base))
        self.assertNotEqual(sha(patched), sha(self.base))
        expected = bytearray(self.base)
        expected_start = self.layout.arch.offset + self.layout.section.offset
        expected[expected_start : expected_start + 78_992] = placeholder
        _, info = pt.patch_bytes(self.base, placeholder)
        self.assertEqual(len(patched), len(expected))
        self.assertEqual(info["padding_bytes"], 0)
        self.assertIn("zero_padding=0 bytes", result.stdout)
        # The embedded bytes equal the input exactly.
        embedded = patched[expected_start : expected_start + 78_992]
        self.assertEqual(embedded, placeholder)
        self.assertEqual(sha(embedded), sha(placeholder))
        # The arm64 slice and all bytes before the arm64e slice are untouched.
        self.assertEqual(patched[: self.layout.arch.offset], self.base[: self.layout.arch.offset])
        self.assertEqual(patched[0x4000:0xAF340], self.base[0x4000:0xAF340])
        # Only the __SBTweak bytes and the two CodeDirectory hash tables may change.
        offsets = diff_offsets(self.base, patched)
        allowed = set(range(expected_start, expected_start + 78_992))
        for start, end in signature_slot_ranges(self.base, self.layout):
            allowed.update(range(start, end))
        self.assertTrue(offsets)
        self.assertTrue(all(offset in allowed for offset in offsets))
        # Hash tables were actually repaired; before repair exactly the changed data pages were invalid.
        expected_pages = sorted({(offset - self.layout.arch.offset) // 4096 for offset in offsets if offset < expected_start + 78_992})
        before_repair = info["signature"]["before_repair"]
        for entry in before_repair:
            self.assertEqual(entry["bad_pages"], expected_pages)
        self.assertGreater(info["signature"]["changed_slots"], 0)
        self.assertEqual(set(info["signature"]["changed_by"]), {"sha1", "sha256"})
        after_data = patched[self.layout.arch.offset : self.layout.arch.offset + self.layout.arch.size]
        verified = pt.verify_code_directories(after_data, self.layout.sig_offset, self.layout.sig_size)
        self.assertTrue(all(v["valid_slots"] == v["total_slots"] == 169 for v in verified))
        self.assertIn("sha1 169/169 valid", result.stdout)
        self.assertIn("sha256 169/169 valid", result.stdout)
        lief_info = lief_summary(output_path)
        self.assertEqual([entry["nb_cmds"] for entry in lief_info], [20, 20])
        self.assertEqual(lief_info[1]["sections"]["__SBTweak"], {"offset": 0x527F, "size": 78_992})
        self.assertEqual(lief_info[1]["sections"]["__CMTweak"], {"offset": 0x1870F, "size": 67_816})
        self.assertEqual(lief_info[1]["sections"]["__KExploit"], {"offset": 0x28FF7, "size": 492_721})
        RESULTS["same_size_placeholder"] = {
            "placeholder": str(placeholder_path),
            "placeholder_sha256": sha(placeholder),
            "output": str(output_path),
            "output_sha256": sha(patched),
            "changed_bytes_total": info["changed_bytes_total"],
            "changed_slots": info["signature"]["changed_slots"],
            "changed_by": info["signature"]["changed_by"],
            "bad_pages_before_repair": before_repair[0]["bad_pages"],
            "cdhash_after": [v["cdhash_sha256"] for v in verified],
            "lief": lief_info,
        }

    def test_03_smaller_placeholder_is_zero_padded(self) -> None:
        placeholder = make_placeholder(0x80000002, 0x1000, b"RLX-SMALL-PLACEHOLDER")
        placeholder_path = OUT / "placeholder_small.dylib"
        placeholder_path.write_bytes(placeholder)
        output_path = OUT / "patched_placeholder_small.dylib"
        result = run_cli(placeholder_path, output_path)
        self.assertEqual(result.returncode, 0, result.stderr)
        (OUT / "cli_small.log").write_text(result.stdout, encoding="utf-8")
        patched = output_path.read_bytes()
        _, info = pt.patch_bytes(self.base, placeholder)
        self.assertEqual(len(patched), len(self.base))
        self.assertEqual(info["input_embedded_size"], 4096)
        self.assertEqual(info["padding_bytes"], 78_992 - 4096)
        self.assertIn("zero_padding=74896 bytes", result.stdout)
        expected_start = self.layout.arch.offset + self.layout.section.offset
        embedded = patched[expected_start : expected_start + 78_992]
        self.assertEqual(embedded[:4096], placeholder)
        self.assertEqual(embedded[4096:], bytes(78_992 - 4096))
        self.assertEqual(len(embedded), 78_992)
        self.assertEqual(patched[: self.layout.arch.offset], self.base[: self.layout.arch.offset])
        after_data = patched[self.layout.arch.offset : self.layout.arch.offset + self.layout.arch.size]
        verified = pt.verify_code_directories(after_data, self.layout.sig_offset, self.layout.sig_size)
        self.assertTrue(all(v["valid_slots"] == v["total_slots"] == 169 for v in verified))
        lief_info = lief_summary(output_path)
        self.assertEqual(lief_info[1]["sections"]["__SBTweak"], {"offset": 0x527F, "size": 78_992})
        RESULTS["small_placeholder"] = {
            "placeholder": str(placeholder_path),
            "placeholder_sha256": sha(placeholder),
            "output": str(output_path),
            "output_sha256": sha(patched),
            "padding_bytes": info["padding_bytes"],
            "changed_bytes_total": info["changed_bytes_total"],
            "changed_slots": info["signature"]["changed_slots"],
            "bad_pages_before_repair": info["signature"]["before_repair"][0]["bad_pages"],
            "cdhash_after": [v["cdhash_sha256"] for v in verified],
            "lief": lief_info,
        }

    def test_04_fat_input_auto_selects_arm64e(self) -> None:
        arm64_poison = make_placeholder(0, 0x1000, b"ARM64-MUST-NOT-BE-SELECTED", fill=0x41)
        arm64e_payload = make_placeholder(0x80000002, 0x1800, b"RLX-ARM64E-FAT-INPUT")
        fat_input = make_synthetic_fat(arm64_poison, arm64e_payload)
        fat_path = OUT / "fat_input_placeholder.dylib"
        fat_path.write_bytes(fat_input)
        output_path = OUT / "patched_from_fat_input.dylib"
        result = run_cli(fat_path, output_path)
        self.assertEqual(result.returncode, 0, result.stderr)
        (OUT / "cli_fat_input.log").write_text(result.stdout, encoding="utf-8")
        patched = output_path.read_bytes()
        _, info = pt.patch_bytes(self.base, fat_input)
        self.assertEqual(info["input_container"], "fat")
        self.assertEqual(info["input_arch_index"], 1)
        self.assertEqual(info["input_embedded_size"], 0x1800)
        self.assertEqual(info["padding_bytes"], 78_992 - 0x1800)
        self.assertIn("container=fat arch[1]", result.stdout)
        expected_start = self.layout.arch.offset + self.layout.section.offset
        embedded = patched[expected_start : expected_start + 78_992]
        self.assertEqual(embedded[:0x1800], arm64e_payload)
        self.assertEqual(embedded[0x1800:], bytes(78_992 - 0x1800))
        self.assertNotIn(b"ARM64-MUST-NOT-BE-SELECTED", embedded)
        after_data = patched[self.layout.arch.offset : self.layout.arch.offset + self.layout.arch.size]
        verified = pt.verify_code_directories(after_data, self.layout.sig_offset, self.layout.sig_size)
        self.assertTrue(all(v["valid_slots"] == v["total_slots"] == 169 for v in verified))
        lief_info = lief_summary(output_path)
        self.assertEqual(lief_info[1]["sections"]["__SBTweak"], {"offset": 0x527F, "size": 78_992})
        RESULTS["fat_input"] = {
            "input": str(fat_path),
            "input_sha256": sha(fat_input),
            "selected_arch_index": info["input_arch_index"],
            "output": str(output_path),
            "output_sha256": sha(patched),
            "padding_bytes": info["padding_bytes"],
            "changed_slots": info["signature"]["changed_slots"],
            "lief": lief_info,
        }

    def test_05_rejects_oversize_wrong_arch_and_bad_magic(self) -> None:
        cases: list[tuple[str, bytes, str]] = [
            ("oversize_fat_as_input", self.base, "too large"),
            ("oversize_thin_arm64e", self.base[0xB0000 : 0xB0000 + 701_360], "too large"),
            ("wrong_arch_arm64", self.base[0x4000 : 0x4000 + 701_248], "no arm64e slice"),
            ("bad_magic", b"\x00" * 128, "not a little-endian 64-bit Mach-O"),
        ]
        rejection: dict[str, Any] = {}
        for name, data, expected_message in cases:
            with self.subTest(name=name):
                with self.assertRaises(pt.PatchError) as context:
                    pt.patch_bytes(self.base, data)
                self.assertIn(expected_message, str(context.exception))
                bad_input = OUT / f"invalid_{name}.bin"
                bad_input.write_bytes(data)
                bad_output = OUT / f"should_not_exist_{name}.dylib"
                if bad_output.exists():
                    bad_output.unlink()
                result = run_cli(bad_input, bad_output)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected_message, result.stderr)
                self.assertFalse(bad_output.exists())
                rejection[name] = {"returncode": result.returncode, "error": result.stderr.strip()}
        RESULTS["rejections"] = rejection

    def test_06_no_rehash_is_diagnostic_only_and_keeps_outer_size(self) -> None:
        placeholder = make_placeholder(0x80000002, 0x1000, b"RLX-NO-REHASH-DIAGNOSTIC")
        patched, info = pt.patch_bytes(self.base, placeholder, rehash_code_directories=False)
        self.assertEqual(len(patched), len(self.base))
        self.assertTrue(info["signature"]["skipped"])
        self.assertEqual(info["signature"]["changed_slots"], 0)
        after = info["signature"]["after_repair"]
        self.assertTrue(all(v["valid_slots"] < v["total_slots"] for v in after))
        self.assertTrue(all(v["bad_pages"] for v in after))
        RESULTS["no_rehash_diagnostic"] = {
            "outer_size_unchanged": len(patched) == len(self.base),
            "signature_after_without_repair": [
                {"hash": v["hash"], "valid_slots": v["valid_slots"], "total_slots": v["total_slots"], "bad_pages": v["bad_pages"]}
                for v in after
            ],
        }


if __name__ == "__main__":
    unittest.main(verbosity=2)
