#!/usr/bin/env python3
"""Unit tests for orbis_sysent_boundary_auditor.py using synthetic sysent tables & ELF64 fixtures."""

import os
import struct
import tempfile
import unittest
from tools.orbis_sysent_boundary_auditor import (
    SYSENT_STRUCT_FMT,
    SYSENT_STRUCT_SIZE,
    SYF_CAPENABLED,
    SYF_NOLOCK,
    audit_sysent_table,
    diff_sysent_reports,
)


def pack_sysent_entry(
    narg: int,
    sy_call: int,
    auevent: int = 0,
    systrace_func: int = 0,
    sy_entry: int = 0,
    sy_return: int = 0,
    flags: int = 0,
    thrcnt: int = 0,
) -> bytes:
    return struct.pack(
        SYSENT_STRUCT_FMT,
        narg,
        0,
        sy_call,
        auevent,
        0,
        0,
        systrace_func,
        sy_entry,
        sy_return,
        flags,
        thrcnt,
    )


def wrap_in_elf64_with_sysent_symbol(sysent_blob: bytes) -> bytes:
    """Wrap raw sysent table inside a minimal ELF64 binary with a `.data` section and `sysent` symbol."""
    shstrtab = b"\x00.shstrtab\x00.data\x00.strtab\x00.symtab\x00"
    strtab = b"\x00sysent\x00"

    ehdr_size = 64
    phnum = 1
    phentsize = 56
    phoff = ehdr_size

    data_vaddr = 0xFFFFFFFF81000000
    data_off = phoff + phnum * phentsize
    shstr_off = data_off + len(sysent_blob)
    strtab_off = shstr_off + len(shstrtab)
    symtab_off = strtab_off + len(strtab)

    sym_null = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
    # st_name=1 ("sysent"), STB_GLOBAL (1) << 4 | STT_OBJECT (1), st_shndx=2 (.data)
    sym_sysent = struct.pack("<IBBHQQ", 1, (1 << 4) | 1, 0, 2, data_vaddr, len(sysent_blob))
    symtab = sym_null + sym_sysent

    shoff = symtab_off + len(symtab)

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01\x09" + b"\x00" * 8,
        2,   # ET_EXEC
        62,  # EM_X86_64
        1,
        0xFFFFFFFF80100000,
        phoff,
        shoff,
        0,
        ehdr_size,
        phentsize,
        phnum,
        64,
        5,
        1,
    )

    ph_load = struct.pack(
        "<IIQQQQQQ",
        1,  # PT_LOAD
        6,  # PF_R | PF_W
        data_off,
        data_vaddr,
        data_vaddr,
        len(sysent_blob),
        len(sysent_blob),
        0x1000,
    )

    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_shstr = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    sh_data = struct.pack("<IIQQQQIIQQ", 11, 1, 3, data_vaddr, data_off, len(sysent_blob), 0, 0, 8, 0)
    sh_strtab = struct.pack("<IIQQQQIIQQ", 17, 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0)
    sh_symtab = struct.pack("<IIQQQQIIQQ", 25, 2, 0, 0, symtab_off, len(symtab), 3, 1, 8, 24)

    return ehdr + ph_load + sysent_blob + shstrtab + strtab + symtab + sh_null + sh_shstr + sh_data + sh_strtab + sh_symtab


class TestOrbisSysentBoundaryAuditor(unittest.TestCase):
    def test_struct_size_is_48_bytes(self):
        self.assertEqual(SYSENT_STRUCT_SIZE, 48)

    def test_audit_elf64_auto_locate_and_boundary_findings(self):
        nosys_ptr = 0xFFFFFFFF80200100
        read_ptr = 0xFFFFFFFF80201400
        corrupt_user_ptr = 0x0000000800401000
        ioctl_ptr = 0xFFFFFFFF80208800

        raw_entries = []
        for sysno in range(55):
            if sysno == 0:
                raw_entries.append(pack_sysent_entry(0, nosys_ptr))
            elif sysno == 3:
                raw_entries.append(pack_sysent_entry(3, read_ptr, flags=SYF_CAPENABLED))
            elif sysno == 4:
                raw_entries.append(pack_sysent_entry(12, corrupt_user_ptr))
            elif sysno == 54:
                raw_entries.append(pack_sysent_entry(3, ioctl_ptr, flags=SYF_CAPENABLED | SYF_NOLOCK))
            else:
                raw_entries.append(pack_sysent_entry(0, nosys_ptr))

        elf_bytes = wrap_in_elf64_with_sysent_symbol(b"".join(raw_entries))

        with tempfile.TemporaryDirectory() as tmp:
            kernel_path = os.path.join(tmp, "orbis_kernel_1304.elf")
            with open(kernel_path, "wb") as f:
                f.write(elf_bytes)

            report = audit_sysent_table(kernel_path)
            self.assertEqual(report.entry_count, 55)
            self.assertEqual(report.summary["active_handlers"], 2)
            self.assertEqual(report.summary["capsicum_enabled"], 2)

            findings_by_sysno = {item["sysno"]: item["findings"] for item in report.boundary_findings}
            self.assertIn(4, findings_by_sysno)
            self.assertTrue(any("INVALID_NARG" in msg for msg in findings_by_sysno[4]))
            self.assertTrue(any("NON_CANONICAL_HANDLER" in msg for msg in findings_by_sysno[4]))

            self.assertIn(54, findings_by_sysno)
            self.assertTrue(any("CAPSICUM_BOUNDARY_EXPOSURE" in msg for msg in findings_by_sysno[54]))
            self.assertTrue(any("UNSERIALIZED_SUBSYSTEM_ENTRY" in msg for msg in findings_by_sysno[54]))

    def test_diff_sysent_revisions_1304_vs_1402(self):
        nosys_ptr = 0xFFFFFFFF80200100
        ioctl_1304 = 0xFFFFFFFF80208800
        ioctl_1402 = 0xFFFFFFFF80208920

        blob_1304 = b"".join(
            [
                pack_sysent_entry(0, nosys_ptr),
                pack_sysent_entry(1, 0xFFFFFFFF80200500),
                pack_sysent_entry(3, ioctl_1304, flags=SYF_CAPENABLED),
            ]
        )
        blob_1402 = b"".join(
            [
                pack_sysent_entry(0, nosys_ptr),
                pack_sysent_entry(1, 0xFFFFFFFF80200500),
                pack_sysent_entry(3, ioctl_1402, flags=0),
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            p1304 = os.path.join(tmp, "sysent_1304.bin")
            p1402 = os.path.join(tmp, "sysent_1402.bin")
            with open(p1304, "wb") as f:
                f.write(blob_1304)
            with open(p1402, "wb") as f:
                f.write(blob_1402)

            r1304 = audit_sysent_table(p1304, offset=0)
            r1402 = audit_sysent_table(p1402, offset=0)
            delta = diff_sysent_reports(r1304, r1402)

            self.assertEqual(len(delta["flag_changes"]), 1)
            self.assertEqual(delta["flag_changes"][0]["sysno"], 2)
            self.assertEqual(delta["flag_changes"][0]["base_flags"], ["SYF_CAPENABLED"])
            self.assertEqual(delta["flag_changes"][0]["target_flags"], [])

            self.assertEqual(len(delta["handler_pointer_deltas"]), 1)
            self.assertEqual(delta["handler_pointer_deltas"][0]["delta"], 0x120)


if __name__ == "__main__":
    unittest.main()
