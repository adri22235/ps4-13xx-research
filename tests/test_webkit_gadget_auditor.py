#!/usr/bin/env python3
"""Unit tests for tools/orbis_webkit_gadget_auditor.py and webkit_gadgets_1405.js."""

import struct
import tempfile
import unittest
from pathlib import Path

from tools.orbis_webkit_gadget_auditor import (
    EM_X86_64,
    PF_R,
    PF_X,
    PT_LOAD,
    diff_gadget_surfaces,
    parse_webkit_gadgets_js,
    scan_gadget_surface,
    verify_gadgets_against_binary,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def build_synthetic_webkit_elf(rx_payload: bytes, trailing_nonexec: bytes = b"") -> bytes:
    """Build a minimal ET_DYN ELF64 with PT_LOAD[0] PF_R|PF_X at file offset 0x4000, vaddr 0x0."""
    ehdr_size = 64
    phoff = ehdr_size
    phentsize = 56
    phnum = 2 if trailing_nonexec else 1
    rx_offset = 0x4000

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01\x09" + b"\x00" * 8,
        3,  # ET_DYN
        EM_X86_64,
        1,
        0,
        phoff,
        0,
        0,
        ehdr_size,
        phentsize,
        phnum,
        64,
        0,
        0,
    )
    ph_rx = struct.pack(
        "<IIQQQQQQ",
        PT_LOAD,
        PF_R | PF_X,
        rx_offset,
        0x0,
        0x0,
        len(rx_payload),
        len(rx_payload),
        0x1000,
    )
    headers = ehdr + ph_rx
    if trailing_nonexec:
        dyn_offset = rx_offset + len(rx_payload)
        ph_dyn = struct.pack(
            "<IIQQQQQQ",
            0x61000000,  # PT_SCE_DYNLIBDATA (non-executable metadata)
            PF_R,
            dyn_offset,
            0x0,
            0x0,
            len(trailing_nonexec),
            0x0,
            0x10,
        )
        headers += ph_dyn

    pad = b"\x00" * (rx_offset - len(headers))
    return headers + pad + rx_payload + trailing_nonexec


class TestOrbisWebkitGadgetAuditor(unittest.TestCase):
    def test_webkit_gadgets_1405_schema_and_bounds(self) -> None:
        js_path = REPO_ROOT / "webkit_gadgets_1405.js"
        gadgets, meta = parse_webkit_gadgets_js(js_path.read_text(encoding="utf-8"))

        self.assertEqual(meta["target_firmware"], "14.05")
        self.assertEqual(meta["orbis_build_id"], "J02702842")
        self.assertEqual(meta["webkit_branch"], "1400.Neko.ORBIS.Dist")
        self.assertEqual(
            meta["binary_sha256"],
            "6fc032d3252bff5dc7ac057b98d4bc72a8c22ebed7a9c894cef41b9e0bc8cb05",
        )
        self.assertEqual(meta["pt_load_rx_file_offset"], 0x4000)
        self.assertEqual(meta["pt_load_rx_filesz"], 0x03AD0460)

        self.assertIsNone(gadgets["wk_XCHG_RAX_RSP_RET"])
        self.assertEqual(gadgets["wk_RET"], 0x00000032)
        self.assertEqual(gadgets["wk_PUSH_RDX_POP_RSP_RET"], 0x02AE81CA)
        self.assertGreaterEqual(len(gadgets), 32)

        for name, rva in gadgets.items():
            if rva is not None:
                self.assertGreaterEqual(rva, 0, msg=name)
                self.assertLess(rva, 0x03AD0460, msg=f"{name} exceeds PT_LOAD[0] RX filesz")

    def test_verify_gadgets_catches_nonexec_and_matches_valid_rvas(self) -> None:
        # Place `ret` at RVA 0x00, `pop rax; ret` at RVA 0x10, `push rdx; pop rsp; ret` at RVA 0x20,
        # and put `xchg rax, rsp; ret` bytes strictly inside trailing non-executable metadata.
        rx = bytearray(b"\x90" * 0x40)
        rx[0x00:0x01] = b"\xc3"
        rx[0x10:0x12] = b"\x58\xc3"
        rx[0x20:0x23] = b"\x52\x5c\xc3"
        nonexec = b"\x48\x94\xc3\x00"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            elf_path = tmp_dir / "webkit_synth.sprx"
            elf_path.write_bytes(build_synthetic_webkit_elf(bytes(rx), trailing_nonexec=nonexec))

            good_js = tmp_dir / "good.js"
            good_js.write_text(
                "const g = {\n"
                "  wk_RET: 0x00000000,\n"
                "  wk_POP_RAX_RET: 0x00000010,\n"
                "  wk_PUSH_RDX_POP_RSP_RET: 0x00000020,\n"
                "  wk_XCHG_RAX_RSP_RET: null,\n"
                "};\n",
                encoding="utf-8",
            )
            good_report = verify_gadgets_against_binary(good_js, elf_path)
            self.assertEqual(good_report.status, "PASS")
            self.assertEqual(good_report.passed, 3)
            self.assertEqual(good_report.absent_confirmed, 1)
            self.assertEqual(good_report.failed, 0)

            bad_js = tmp_dir / "bad.js"
            bad_js.write_text(
                "const g = {\n"
                "  wk_RET: 0x00004000,\n"          # raw file offset without bias fails
                "  wk_XCHG_RAX_RSP_RET: 0x00004040,\n"  # non-executable metadata fails
                "};\n",
                encoding="utf-8",
            )
            bad_report = verify_gadgets_against_binary(bad_js, elf_path)
            self.assertEqual(bad_report.status, "FAIL")
            statuses = {f.name: f.status for f in bad_report.findings}
            self.assertEqual(statuses["wk_RET"], "OUTSIDE_EXECUTABLE_PT_LOAD")
            self.assertEqual(statuses["wk_XCHG_RAX_RSP_RET"], "OUTSIDE_EXECUTABLE_PT_LOAD")

    def test_diff_gadget_surfaces_tracks_rva_deltas(self) -> None:
        rx_a = b"\x90" * 0x10 + b"\x5f\xc3" + b"\x90" * 0x10
        rx_b = b"\x90" * 0x24 + b"\x5f\xc3" + b"\x5f\xc3"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            p_a = tmp_dir / "a.sprx"
            p_b = tmp_dir / "b.sprx"
            p_a.write_bytes(build_synthetic_webkit_elf(rx_a))
            p_b.write_bytes(build_synthetic_webkit_elf(rx_b))

            diff = diff_gadget_surfaces(scan_gadget_surface(p_a), scan_gadget_surface(p_b))
            by_name = {d["name"]: d for d in diff["deltas"]}
            self.assertEqual(by_name["wk_POP_RDI_RET"]["base_rva"], "0x00000010")
            self.assertEqual(by_name["wk_POP_RDI_RET"]["target_rva"], "0x00000024")
            self.assertEqual(by_name["wk_POP_RDI_RET"]["rva_delta"], "+0x14")
            self.assertEqual(by_name["wk_POP_RDI_RET"]["count_delta"], 1)


if __name__ == "__main__":
    unittest.main()
