#!/usr/bin/env python3
"""Unit tests for orbis_elf_abi_auditor.py using synthetic ELF64 binaries."""

import os
import struct
import tempfile
import unittest
from tools.orbis_elf_abi_auditor import (
    parse_elf64,
    diff_reports,
    PT_LOAD,
    PT_GNU_STACK,
    PT_GNU_RELRO,
    PF_R,
    PF_W,
    PF_X,
    ET_DYN,
    EM_X86_64,
    SHT_STRTAB,
    SHT_DYNSYM,
    STT_FUNC,
    STB_GLOBAL,
)


def build_synthetic_elf64(nx_enabled: bool = True, func_size: int = 64, extra_func: bool = False) -> bytes:
    shstrtab = b"\x00.shstrtab\x00.dynstr\x00.dynsym\x00"
    dynstr = b"\x00orbis_syscall_guard\x00__stack_chk_fail\x00" + (b"orbis_new_check\x00" if extra_func else b"")

    sym_null = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
    sym_export = struct.pack("<IBBHQQ", 1, (STB_GLOBAL << 4) | STT_FUNC, 0, 1, 0x1000, func_size)
    sym_import = struct.pack("<IBBHQQ", 21, (STB_GLOBAL << 4) | STT_FUNC, 0, 0, 0, 0)
    dynsym = sym_null + sym_export + sym_import
    if extra_func:
        sym_extra = struct.pack("<IBBHQQ", 38, (STB_GLOBAL << 4) | STT_FUNC, 0, 1, 0x1100, 32)
        dynsym += sym_extra

    ehdr_size = 64
    phnum = 3
    phentsize = 56
    phoff = ehdr_size
    sec_data_start = phoff + phnum * phentsize

    shstr_off = sec_data_start
    dynstr_off = shstr_off + len(shstrtab)
    dynsym_off = dynstr_off + len(dynstr)
    shoff = dynsym_off + len(dynsym)

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01\x09" + b"\x00" * 8,
        ET_DYN,
        EM_X86_64,
        1,
        0x1000,
        phoff,
        shoff,
        0,
        ehdr_size,
        phentsize,
        phnum,
        64,
        4,
        1,
    )

    stack_flags = (PF_R | PF_W) if nx_enabled else (PF_R | PF_W | PF_X)
    ph_load = struct.pack("<IIQQQQQQ", PT_LOAD, PF_R | PF_X, 0, 0, 0, shoff, shoff, 0x1000)
    ph_stack = struct.pack("<IIQQQQQQ", PT_GNU_STACK, stack_flags, 0, 0, 0, 0, 0, 0x10)
    ph_relro = struct.pack("<IIQQQQQQ", PT_GNU_RELRO, PF_R, 0, 0x2000, 0x2000, 0x100, 0x100, 0x1)

    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_shstr = struct.pack("<IIQQQQIIQQ", 1, SHT_STRTAB, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    sh_dynstr = struct.pack("<IIQQQQIIQQ", 11, SHT_STRTAB, 0, 0, dynstr_off, len(dynstr), 0, 0, 1, 0)
    sh_dynsym = struct.pack("<IIQQQQIIQQ", 19, SHT_DYNSYM, 0, 0, dynsym_off, len(dynsym), 2, 1, 8, 24)

    return ehdr + ph_load + ph_stack + ph_relro + shstrtab + dynstr + dynsym + sh_null + sh_shstr + sh_dynstr + sh_dynsym


class TestOrbisElfAbiAuditor(unittest.TestCase):
    def test_parse_mitigations_and_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = os.path.join(tmp, "libkernel_1304.sprx.elf")
            with open(bin_path, "wb") as f:
                f.write(build_synthetic_elf64(nx_enabled=True, func_size=64, extra_func=False))

            rep = parse_elf64(bin_path)
            self.assertTrue(rep.mitigations["DEP_NX"])
            self.assertTrue(rep.mitigations["PIE_ASLR"])
            self.assertTrue(rep.mitigations["STACK_CANARY"])
            self.assertEqual(rep.mitigations["RELRO"], "PARTIAL_RELRO")
            self.assertEqual(len(rep.exported_functions), 1)
            self.assertEqual(rep.exported_functions[0].name, "orbis_syscall_guard")
            self.assertEqual(len(rep.imported_functions), 1)
            self.assertEqual(rep.imported_functions[0].name, "__stack_chk_fail")

    def test_diff_firmware_revisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            p1304 = os.path.join(tmp, "fw_1304.elf")
            p1402 = os.path.join(tmp, "fw_1402.elf")
            with open(p1304, "wb") as f:
                f.write(build_synthetic_elf64(nx_enabled=True, func_size=64, extra_func=False))
            with open(p1402, "wb") as f:
                f.write(build_synthetic_elf64(nx_enabled=True, func_size=96, extra_func=True))

            delta = diff_reports(parse_elf64(p1304), parse_elf64(p1402))
            self.assertEqual(delta["added_exported_symbols"], ["orbis_new_check"])
            self.assertEqual(len(delta["modified_exported_symbols"]), 1)
            self.assertEqual(delta["modified_exported_symbols"][0]["size_delta"], 32)


if __name__ == "__main__":
    unittest.main()
