#!/usr/bin/env python3
"""
orbis_elf_abi_auditor.py — Static ELF64 Mitigation & Differential Symbol Auditor
for FreeBSD / Orbis OS Userland & Kernel Modules (ISO/IEC 29147 & ISO/IEC 30111).

Zero external dependencies (Python 3.11+ standard library only).
"""

import argparse
import hashlib
import json
import os
import struct
import sys
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Tuple

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1

ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
ET_CORE = 4

EM_X86_64 = 62

PT_NULL = 0
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_PHDR = 6
PT_TLS = 7
PT_GNU_EH_FRAME = 0x6474E550
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_DYNSYM = 11

DT_NULL = 0
DT_NEEDED = 1
DT_PLTGOT = 3
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB

DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000

STT_NOTYPE = 0
STT_OBJECT = 1
STT_FUNC = 2
STT_SECTION = 3
STT_FILE = 4

STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2


@dataclass
class SymbolEntry:
    name: str
    value: int
    size: int
    sym_type: str
    bind: str
    shndx: int


@dataclass
class SegmentEntry:
    p_type: str
    flags: str
    offset: int
    vaddr: int
    filesz: int
    memsz: int
    align: int


@dataclass
class BinaryAuditReport:
    file_path: str
    sha256: str
    file_size: int
    elf_type: str
    machine: str
    entry_point: str
    mitigations: Dict[str, object]
    needed_libraries: List[str]
    segments: List[SegmentEntry]
    exported_functions: List[SymbolEntry]
    imported_functions: List[SymbolEntry]


def _p_type_name(p_type: int) -> str:
    mapping = {
        PT_NULL: "PT_NULL",
        PT_LOAD: "PT_LOAD",
        PT_DYNAMIC: "PT_DYNAMIC",
        PT_INTERP: "PT_INTERP",
        PT_NOTE: "PT_NOTE",
        PT_PHDR: "PT_PHDR",
        PT_TLS: "PT_TLS",
        PT_GNU_EH_FRAME: "PT_GNU_EH_FRAME",
        PT_GNU_STACK: "PT_GNU_STACK",
        PT_GNU_RELRO: "PT_GNU_RELRO",
    }
    return mapping.get(p_type, f"0x{p_type:08x}")


def _p_flags_str(flags: int) -> str:
    r = "R" if (flags & PF_R) else "-"
    w = "W" if (flags & PF_W) else "-"
    x = "X" if (flags & PF_X) else "-"
    return f"{r}{w}{x}"


def _e_type_name(e_type: int) -> str:
    mapping = {
        ET_REL: "ET_REL (Relocatable)",
        ET_EXEC: "ET_EXEC (Executable)",
        ET_DYN: "ET_DYN (Shared Object / PIE)",
        ET_CORE: "ET_CORE (Core Dump)",
    }
    return mapping.get(e_type, f"UNKNOWN(0x{e_type:x})")


def _sym_type_name(st_info: int) -> str:
    t = st_info & 0x0F
    mapping = {
        STT_NOTYPE: "NOTYPE",
        STT_OBJECT: "OBJECT",
        STT_FUNC: "FUNC",
        STT_SECTION: "SECTION",
        STT_FILE: "FILE",
    }
    return mapping.get(t, f"TYPE_{t}")


def _sym_bind_name(st_info: int) -> str:
    b = st_info >> 4
    mapping = {
        STB_LOCAL: "LOCAL",
        STB_GLOBAL: "GLOBAL",
        STB_WEAK: "WEAK",
    }
    return mapping.get(b, f"BIND_{b}")


def _read_cstring(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    return data[offset:end].decode("utf-8", errors="replace")


def parse_elf64(file_path: str) -> BinaryAuditReport:
    with open(file_path, "rb") as f:
        data = f.read()

    if len(data) < 64 or data[:4] != ELF_MAGIC:
        raise ValueError(f"{file_path}: Not a valid ELF binary (missing 0x7F 'ELF' magic)")

    ei_class = data[4]
    ei_data = data[5]
    if ei_class != ELFCLASS64 or ei_data != ELFDATA2LSB:
        raise ValueError(
            f"{file_path}: Unsupported ELF format (class={ei_class}, data={ei_data}); "
            "expected ELF64 little-endian (System V AMD64 ABI)"
        )

    sha256 = hashlib.sha256(data).hexdigest()

    (
        e_type,
        e_machine,
        _e_version,
        e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)

    machine_str = "EM_X86_64 (AMD64)" if e_machine == EM_X86_64 else f"0x{e_machine:x}"

    segments: List[SegmentEntry] = []
    has_gnu_stack = False
    nx_enabled = True
    has_gnu_relro = False
    wx_segments = 0
    dyn_offset = None
    dyn_size = None

    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(data):
            break
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        segments.append(
            SegmentEntry(
                p_type=_p_type_name(p_type),
                flags=_p_flags_str(p_flags),
                offset=p_offset,
                vaddr=p_vaddr,
                filesz=p_filesz,
                memsz=p_memsz,
                align=p_align,
            )
        )
        if p_type == PT_LOAD and (p_flags & PF_W) and (p_flags & PF_X):
            wx_segments += 1
        if p_type == PT_GNU_STACK:
            has_gnu_stack = True
            nx_enabled = not bool(p_flags & PF_X)
        if p_type == PT_GNU_RELRO:
            has_gnu_relro = True
        if p_type == PT_DYNAMIC:
            dyn_offset = p_offset
            dyn_size = p_filesz

    sections: List[Tuple[str, int, int, int, int, int, int, int]] = []
    shstr_offset = 0
    if e_shoff > 0 and e_shnum > 0 and e_shstrndx < e_shnum:
        shstr_hdr_off = e_shoff + e_shstrndx * e_shentsize
        if shstr_hdr_off + 64 <= len(data):
            _, _, _, _, shstr_offset, _, _, _, _, _ = struct.unpack_from(
                "<IIQQQQIIQQ", data, shstr_hdr_off
            )

    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + 64 > len(data):
            break
        (
            sh_name,
            sh_type,
            sh_flags,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            _sh_info,
            _sh_addralign,
            sh_entsize,
        ) = struct.unpack_from("<IIQQQQIIQQ", data, off)
        sec_name = _read_cstring(data, shstr_offset + sh_name) if shstr_offset else f"sec_{i}"
        sections.append((sec_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize))

    bind_now = False
    is_pie = (e_type == ET_DYN)
    needed_indices: List[int] = []
    dyn_strtab_vaddr: Optional[int] = None

    if dyn_offset is not None and dyn_size is not None and dyn_offset + dyn_size <= len(data):
        pos = dyn_offset
        end = dyn_offset + dyn_size
        while pos + 16 <= end:
            d_tag, d_val = struct.unpack_from("<QQ", data, pos)
            pos += 16
            if d_tag == DT_NULL:
                break
            elif d_tag == DT_NEEDED:
                needed_indices.append(d_val)
            elif d_tag == DT_STRTAB:
                dyn_strtab_vaddr = d_val
            elif d_tag == DT_BIND_NOW:
                bind_now = True
            elif d_tag == DT_FLAGS and (d_val & DF_BIND_NOW):
                bind_now = True
            elif d_tag == DT_FLAGS_1:
                if d_val & DF_1_NOW:
                    bind_now = True
                if d_val & DF_1_PIE:
                    is_pie = True

    dynstr_file_offset: Optional[int] = None
    for sec_name, sh_type, _flags, sh_addr, sh_offset, _size, _link, _entsize in sections:
        if sec_name == ".dynstr" and sh_type == SHT_STRTAB:
            dynstr_file_offset = sh_offset
            break

    if dynstr_file_offset is None and dyn_strtab_vaddr is not None:
        for seg in segments:
            if seg.p_type == "PT_LOAD" and seg.vaddr <= dyn_strtab_vaddr < seg.vaddr + seg.filesz:
                dynstr_file_offset = seg.offset + (dyn_strtab_vaddr - seg.vaddr)
                break

    needed_libraries: List[str] = []
    if dynstr_file_offset is not None:
        for idx in needed_indices:
            lib = _read_cstring(data, dynstr_file_offset + idx)
            if lib:
                needed_libraries.append(lib)

    exported_funcs: List[SymbolEntry] = []
    imported_funcs: List[SymbolEntry] = []
    stack_canary_detected = False

    for sec_name, sh_type, _flags, _addr, sh_offset, sh_size, sh_link, sh_entsize in sections:
        if sh_type not in (SHT_DYNSYM, SHT_SYMTAB) or sh_entsize < 24:
            continue
        if sh_link >= len(sections):
            continue
        strtab_off = sections[sh_link][4]
        count = sh_size // sh_entsize
        for idx in range(count):
            entry_off = sh_offset + idx * sh_entsize
            if entry_off + 24 > len(data):
                break
            st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", data, entry_off
            )
            sym_name = _read_cstring(data, strtab_off + st_name)
            if not sym_name:
                continue
            if sym_name in ("__stack_chk_fail", "__stack_chk_guard"):
                stack_canary_detected = True

            s_type = _sym_type_name(st_info)
            s_bind = _sym_bind_name(st_info)
            if s_type == "FUNC":
                entry = SymbolEntry(
                    name=sym_name,
                    value=st_value,
                    size=st_size,
                    sym_type=s_type,
                    bind=s_bind,
                    shndx=st_shndx,
                )
                if st_shndx == 0:
                    imported_funcs.append(entry)
                elif sh_type == SHT_DYNSYM and s_bind in ("GLOBAL", "WEAK"):
                    exported_funcs.append(entry)

    if has_gnu_relro and bind_now:
        relro_status = "FULL_RELRO"
    elif has_gnu_relro:
        relro_status = "PARTIAL_RELRO"
    else:
        relro_status = "NO_RELRO"

    mitigations = {
        "DEP_NX": nx_enabled,
        "GNU_STACK_PRESENT": has_gnu_stack,
        "PIE_ASLR": is_pie,
        "RELRO": relro_status,
        "STACK_CANARY": stack_canary_detected,
        "WX_LOAD_SEGMENTS": wx_segments,
    }

    return BinaryAuditReport(
        file_path=os.path.abspath(file_path),
        sha256=sha256,
        file_size=len(data),
        elf_type=_e_type_name(e_type),
        machine=machine_str,
        entry_point=f"0x{e_entry:x}",
        mitigations=mitigations,
        needed_libraries=needed_libraries,
        segments=segments,
        exported_functions=sorted(exported_funcs, key=lambda s: s.value),
        imported_functions=sorted(imported_funcs, key=lambda s: s.name),
    )


def diff_reports(base: BinaryAuditReport, target: BinaryAuditReport) -> Dict[str, object]:
    base_exports = {s.name: s for s in base.exported_functions}
    target_exports = {s.name: s for s in target.exported_functions}

    added_exports = sorted(set(target_exports.keys()) - set(base_exports.keys()))
    removed_exports = sorted(set(base_exports.keys()) - set(target_exports.keys()))
    common_exports = sorted(set(base_exports.keys()) & set(target_exports.keys()))

    changed_symbols = []
    for name in common_exports:
        b_sym = base_exports[name]
        t_sym = target_exports[name]
        if b_sym.value != t_sym.value or b_sym.size != t_sym.size:
            changed_symbols.append(
                {
                    "symbol": name,
                    "base_addr": f"0x{b_sym.value:x}",
                    "target_addr": f"0x{t_sym.value:x}",
                    "base_size": b_sym.size,
                    "target_size": t_sym.size,
                    "size_delta": t_sym.size - b_sym.size,
                }
            )

    base_imports = {s.name for s in base.imported_functions}
    target_imports = {s.name for s in target.imported_functions}

    mitigation_deltas = {}
    for key in base.mitigations:
        if base.mitigations[key] != target.mitigations.get(key):
            mitigation_deltas[key] = {
                "base": base.mitigations[key],
                "target": target.mitigations.get(key),
            }

    return {
        "base_binary": base.file_path,
        "target_binary": target.file_path,
        "base_sha256": base.sha256,
        "target_sha256": target.sha256,
        "mitigation_deltas": mitigation_deltas,
        "added_exported_symbols": added_exports,
        "removed_exported_symbols": removed_exports,
        "modified_exported_symbols": changed_symbols,
        "added_imported_symbols": sorted(target_imports - base_imports),
        "removed_imported_symbols": sorted(base_imports - target_imports),
    }


def format_markdown_audit(report: BinaryAuditReport) -> str:
    lines = [
        f"# ELF64 Security & ABI Audit: `{os.path.basename(report.file_path)}`",
        "",
        "## Binary Metadata",
        f"- **SHA-256:** `{report.sha256}`",
        f"- **Size:** `{report.file_size}` bytes",
        f"- **ELF Type:** `{report.elf_type}`",
        f"- **Architecture:** `{report.machine}`",
        f"- **Entry Point:** `{report.entry_point}`",
        "",
        "## Exploit Mitigation Matrix",
        "| Mitigation | Status |",
        "| :--- | :--- |",
    ]
    for k, v in report.mitigations.items():
        lines.append(f"| `{k}` | `{v}` |")

    lines.extend(
        [
            "",
            "## Program Headers (`PT_*`)",
            "| Type | Flags | Offset | VirtAddr | FileSz | MemSz | Align |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for seg in report.segments:
        lines.append(
            f"| `{seg.p_type}` | `{seg.flags}` | `0x{seg.offset:x}` | "
            f"`0x{seg.vaddr:x}` | `0x{seg.filesz:x}` | `0x{seg.memsz:x}` | `0x{seg.align:x}` |"
        )

    lines.extend(["", f"## Exported Functions (`{len(report.exported_functions)}`)"])
    for sym in report.exported_functions:
        lines.append(f"- `0x{sym.value:08x}` (`{sym.size}` B) — `{sym.name}` [{sym.bind}]")

    lines.extend(["", f"## Imported Functions (`{len(report.imported_functions)}`)"])
    for sym in report.imported_functions:
        lines.append(f"- `{sym.name}` [{sym.bind}]")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Static ELF64 Mitigation & Differential Symbol Auditor for FreeBSD / Orbis OS"
    )
    parser.add_argument("binary", help="Path to target ELF64 binary")
    parser.add_argument(
        "--diff",
        dest="diff_target",
        default="",
        help="Optional second ELF64 binary (e.g., newer firmware revision) for differential symbol/mitigation analysis",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="markdown",
        help="Output report format (default: markdown)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="",
        help="Write report to file instead of stdout",
    )
    args = parser.parse_args()

    base_report = parse_elf64(args.binary)

    if args.diff_target:
        target_report = parse_elf64(args.diff_target)
        delta = diff_reports(base_report, target_report)
        if args.format == "json":
            rendered = json.dumps(delta, indent=2)
        else:
            lines = [
                "# Differential Firmware Binary Comparison",
                f"- **Base:** `{delta['base_binary']}` (`{delta['base_sha256'][:16]}...`)",
                f"- **Target:** `{delta['target_binary']}` (`{delta['target_sha256'][:16]}...`)",
                f"- **Mitigation Deltas:** `{json.dumps(delta['mitigation_deltas'])}`",
                f"- **Added Exports ({len(delta['added_exported_symbols'])}):** {', '.join(delta['added_exported_symbols']) or 'None'}",
                f"- **Removed Exports ({len(delta['removed_exported_symbols'])}):** {', '.join(delta['removed_exported_symbols']) or 'None'}",
                f"- **Modified Symbol Sizes/Offsets ({len(delta['modified_exported_symbols'])}):**",
            ]
            for mod in delta["modified_exported_symbols"]:
                lines.append(
                    f"  - `{mod['symbol']}`: `{mod['base_addr']}` ({mod['base_size']}B) -> "
                    f"`{mod['target_addr']}` ({mod['target_size']}B, delta={mod['size_delta']:+d}B)"
                )
            rendered = "\n".join(lines)
    else:
        if args.format == "json":
            rendered = json.dumps(asdict(base_report), indent=2)
        else:
            rendered = format_markdown_audit(base_report)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as out_f:
            out_f.write(rendered + "\n")
    else:
        print(rendered)

    return 0


if __name__ == "__main__":
    sys.exit(main())
