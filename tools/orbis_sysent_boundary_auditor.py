#!/usr/bin/env python3
"""
orbis_sysent_boundary_auditor.py — FreeBSD / Orbis OS Kernel `sysent` Table
& Syscall Boundary Auditor (ISO/IEC 29147 & ISO/IEC 30111).

Parses 48-byte LP64 `struct sysent` tables from raw kernel images or ELF64
kernel binaries, verifies canonical x86_64 handler pointers, audits Capsicum
capability exposure (`SYF_CAPENABLED`) and locking flags (`SYF_NOLOCK`), and
computes differential syscall surface deltas across firmware revisions (e.g.,
Orbis OS 13.04 vs. 14.00 / 14.02).

Zero external dependencies (Python 3.11+ standard library only).
"""

import argparse
import hashlib
import json
import os
import struct
import sys
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Tuple

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
SHT_SYMTAB = 2
SHT_DYNSYM = 11

# FreeBSD / Orbis OS LP64 `struct sysent` layout (48 bytes = 0x30):
#   0x00: int32_t  sy_narg
#   0x04: uint32_t _pad0
#   0x08: uint64_t sy_call
#   0x10: uint16_t sy_auevent
#   0x12: uint16_t _pad1
#   0x14: uint32_t _pad2
#   0x18: uint64_t sy_systrace_args_func
#   0x20: uint32_t sy_entry
#   0x24: uint32_t sy_return
#   0x28: uint32_t sy_flags
#   0x2C: uint32_t sy_thrcnt
SYSENT_STRUCT_FMT = "<iIQHHIQIIII"
SYSENT_STRUCT_SIZE = struct.calcsize(SYSENT_STRUCT_FMT)

MAX_SYSCALL_ARGS = 8
KERNEL_CANONICAL_MIN = 0xFFFF800000000000
KERNEL_CANONICAL_MAX = 0xFFFFFFFFFFFFFFFF

# Syscall capability & locking flags (sys/sysent.h)
SYF_CAPENABLED = 0x00000001
SYF_NOLOCK = 0x00000002
SYF_ORBIS_CUSTOM = 0x00000100

# Canonical FreeBSD / Orbis OS syscall table reference subset
KNOWN_SYSCALLS: Dict[int, Tuple[str, str]] = {
    0: ("nosys", "core"),
    1: ("sys_exit", "proc"),
    2: ("fork", "proc"),
    3: ("read", "io"),
    4: ("write", "io"),
    5: ("open", "vfs"),
    6: ("close", "vfs"),
    7: ("wait4", "proc"),
    20: ("getpid", "proc"),
    23: ("setuid", "cred"),
    24: ("getuid", "cred"),
    54: ("ioctl", "driver"),
    59: ("execve", "proc"),
    73: ("munmap", "vm"),
    74: ("mprotect", "vm"),
    92: ("fcntl", "vfs"),
    97: ("socket", "net"),
    98: ("connect", "net"),
    104: ("bind", "net"),
    105: ("setsockopt", "net"),
    118: ("getsockopt", "net"),
    202: ("__sysctl", "sysctl"),
    220: ("__semctl", "sysv_ipc"),
    221: ("semget", "sysv_ipc"),
    222: ("semop", "sysv_ipc"),
    228: ("shmget", "sysv_ipc"),
    229: ("shmctl", "sysv_ipc"),
    477: ("mmap", "vm"),
    532: ("pdfork", "capsicum"),
    533: ("pdkill", "capsicum"),
    534: ("pdgetpid", "capsicum"),
    585: ("sys_randomized_path", "orbis_sandbox"),
    591: ("sys_dynlib_dlsym", "orbis_rtld"),
    594: ("sys_dynlib_load_prx", "orbis_rtld"),
    601: ("sys_mdbg_service", "orbis_diag"),
    612: ("sys_budget_get_ptype", "orbis_sandbox"),
}

# Syscalls requiring strict sandbox/capability boundary review if exposed in Capsicum mode
SENSITIVE_BOUNDARY_SYSCALLS = {
    "fork",
    "open",
    "setuid",
    "ioctl",
    "execve",
    "socket",
    "connect",
    "bind",
    "setsockopt",
    "__sysctl",
    "__semctl",
    "shmctl",
    "sys_dynlib_load_prx",
    "sys_mdbg_service",
}


@dataclass
class SysentEntry:
    sysno: int
    name: str
    subsystem: str
    narg: int
    sy_call: int
    sy_call_hex: str
    auevent: int
    systrace_args_func: int
    sy_entry: int
    sy_return: int
    flags: int
    flag_names: List[str]
    thrcnt: int
    status: str
    findings: List[str]


@dataclass
class SysentAuditReport:
    file_path: str
    sha256: str
    table_offset: str
    entry_count: int
    summary: Dict[str, int]
    boundary_findings: List[Dict[str, object]]
    entries: List[SysentEntry]


def _decode_flags(flags: int) -> List[str]:
    names: List[str] = []
    if flags & SYF_CAPENABLED:
        names.append("SYF_CAPENABLED")
    if flags & SYF_NOLOCK:
        names.append("SYF_NOLOCK")
    if flags & SYF_ORBIS_CUSTOM:
        names.append("SYF_ORBIS_CUSTOM")
    known_mask = SYF_CAPENABLED | SYF_NOLOCK | SYF_ORBIS_CUSTOM
    rem = flags & ~known_mask
    if rem:
        names.append(f"RAW_0x{rem:x}")
    return names


def _read_cstring(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    return data[offset:end].decode("utf-8", errors="replace")


def locate_elf_sysent_offset(data: bytes) -> Optional[Tuple[int, int]]:
    """
    Attempt to locate the `sysent` symbol inside an ELF64 kernel binary and
    translate its virtual address to a file offset. Returns (file_offset, byte_size).
    """
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return None
    if data[4] != ELFCLASS64 or data[5] != ELFDATA2LSB:
        return None

    (
        _e_type,
        _e_machine,
        _e_version,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)

    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        return None

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + 64 > len(data):
            break
        sh = struct.unpack_from("<IIQQQQIIQQ", data, off)
        sections.append(sh)

    load_segments = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(data):
            break
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_type == 1:  # PT_LOAD
            load_segments.append((p_vaddr, p_filesz, p_offset))

    for sh in sections:
        _sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, sh_link, _sh_info, _align, sh_entsize = sh
        if sh_type not in (SHT_SYMTAB, SHT_DYNSYM) or sh_entsize < 24 or sh_link >= len(sections):
            continue
        strtab_off = sections[sh_link][4]
        count = sh_size // sh_entsize
        for idx in range(count):
            entry_off = sh_offset + idx * sh_entsize
            if entry_off + 24 > len(data):
                break
            st_name, _st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", data, entry_off
            )
            name = _read_cstring(data, strtab_off + st_name)
            if name == "sysent" and st_value != 0:
                if 0 < st_shndx < len(sections):
                    sec = sections[st_shndx]
                    sec_vaddr, sec_off = sec[3], sec[4]
                    if st_value >= sec_vaddr:
                        return (sec_off + (st_value - sec_vaddr), st_size)
                for p_vaddr, p_filesz, p_offset in load_segments:
                    if p_vaddr <= st_value < p_vaddr + p_filesz:
                        return (p_offset + (st_value - p_vaddr), st_size)
    return None


def is_canonical_kernel_ptr(addr: int) -> bool:
    return KERNEL_CANONICAL_MIN <= addr <= KERNEL_CANONICAL_MAX


def audit_sysent_table(
    file_path: str,
    offset: Optional[int] = None,
    count: Optional[int] = None,
    nosys_addr: Optional[int] = None,
) -> SysentAuditReport:
    with open(file_path, "rb") as f:
        data = f.read()

    sha256 = hashlib.sha256(data).hexdigest()
    detected_size = 0

    if offset is None:
        located = locate_elf_sysent_offset(data)
        if located is not None:
            offset, detected_size = located
        else:
            offset = 0

    if offset < 0 or offset >= len(data):
        raise ValueError(f"Invalid sysent table offset 0x{offset:x} for file size {len(data)} bytes")

    available_bytes = len(data) - offset
    max_possible = available_bytes // SYSENT_STRUCT_SIZE
    if max_possible == 0:
        raise ValueError(
            f"Insufficient bytes at offset 0x{offset:x} ({available_bytes} B < {SYSENT_STRUCT_SIZE} B)"
        )

    if count is None:
        if detected_size > 0:
            count = min(max_possible, detected_size // SYSENT_STRUCT_SIZE)
        else:
            count = max_possible
    elif count > max_possible:
        raise ValueError(
            f"Requested {count} sysent entries ({count * SYSENT_STRUCT_SIZE} B), "
            f"but only {max_possible} entries fit from offset 0x{offset:x}"
        )

    entries: List[SysentEntry] = []
    boundary_findings: List[Dict[str, object]] = []

    inferred_nosys = nosys_addr
    if inferred_nosys is None and count > 0:
        first_narg, _, first_call, *_ = struct.unpack_from(SYSENT_STRUCT_FMT, data, offset)
        if first_narg == 0 and is_canonical_kernel_ptr(first_call):
            inferred_nosys = first_call

    active_count = 0
    nosys_count = 0
    cap_enabled_count = 0
    anomaly_count = 0

    for sysno in range(count):
        rec_off = offset + sysno * SYSENT_STRUCT_SIZE
        (
            sy_narg,
            _pad0,
            sy_call,
            sy_auevent,
            _pad1,
            _pad2,
            sy_systrace,
            sy_entry,
            sy_return,
            sy_flags,
            sy_thrcnt,
        ) = struct.unpack_from(SYSENT_STRUCT_FMT, data, rec_off)

        known_name, subsystem = KNOWN_SYSCALLS.get(
            sysno,
            (
                f"orbis_sys_{sysno}" if sysno >= 580 else f"freebsd_sys_{sysno}",
                "orbis_custom" if sysno >= 580 else "freebsd_core",
            ),
        )
        flag_names = _decode_flags(sy_flags)
        findings: List[str] = []

        if sy_narg < 0 or sy_narg > MAX_SYSCALL_ARGS:
            findings.append(f"INVALID_NARG: sy_narg={sy_narg} outside [0, {MAX_SYSCALL_ARGS}]")

        if sy_call == 0:
            status = "UNRESOLVED_NULL"
            findings.append("NULL_HANDLER: sy_call is 0x0 (unrelocated or wiped slot)")
        elif not is_canonical_kernel_ptr(sy_call):
            status = "NON_CANONICAL_PTR"
            findings.append(
                f"NON_CANONICAL_HANDLER: 0x{sy_call:016x} outside upper-half kernel VA space (SMEP/corruption risk)"
            )
        elif inferred_nosys is not None and sy_call == inferred_nosys:
            status = "NOSYS_STUB"
            nosys_count += 1
        else:
            status = "ACTIVE"
            active_count += 1

        if sy_systrace != 0 and not is_canonical_kernel_ptr(sy_systrace):
            findings.append(f"NON_CANONICAL_SYSTRACE_PTR: 0x{sy_systrace:016x}")

        if sy_flags & SYF_CAPENABLED:
            cap_enabled_count += 1
            if known_name in SENSITIVE_BOUNDARY_SYSCALLS:
                findings.append(
                    f"CAPSICUM_BOUNDARY_EXPOSURE: sensitive syscall '{known_name}' marked SYF_CAPENABLED"
                )

        if (sy_flags & SYF_NOLOCK) and subsystem in ("sysv_ipc", "vfs", "vm", "driver", "orbis_diag"):
            findings.append(
                f"UNSERIALIZED_SUBSYSTEM_ENTRY: '{known_name}' ({subsystem}) executes with SYF_NOLOCK"
            )

        if findings:
            anomaly_count += len(findings)
            boundary_findings.append(
                {
                    "sysno": sysno,
                    "name": known_name,
                    "subsystem": subsystem,
                    "sy_call": f"0x{sy_call:016x}",
                    "flags": flag_names,
                    "findings": findings,
                }
            )

        entries.append(
            SysentEntry(
                sysno=sysno,
                name=known_name,
                subsystem=subsystem,
                narg=sy_narg,
                sy_call=sy_call,
                sy_call_hex=f"0x{sy_call:016x}",
                auevent=sy_auevent,
                systrace_args_func=sy_systrace,
                sy_entry=sy_entry,
                sy_return=sy_return,
                flags=sy_flags,
                flag_names=flag_names,
                thrcnt=sy_thrcnt,
                status=status,
                findings=findings,
            )
        )

    summary = {
        "total_entries": count,
        "active_handlers": active_count,
        "nosys_stubs": nosys_count,
        "capsicum_enabled": cap_enabled_count,
        "total_findings": anomaly_count,
    }

    return SysentAuditReport(
        file_path=os.path.abspath(file_path),
        sha256=sha256,
        table_offset=f"0x{offset:x}",
        entry_count=count,
        summary=summary,
        boundary_findings=boundary_findings,
        entries=entries,
    )


def diff_sysent_reports(base: SysentAuditReport, target: SysentAuditReport) -> Dict[str, object]:
    base_map = {e.sysno: e for e in base.entries}
    target_map = {e.sysno: e for e in target.entries}

    all_sysnos = sorted(set(base_map.keys()) | set(target_map.keys()))
    handler_shifts = []
    flag_changes = []
    state_transitions = []
    narg_changes = []

    for sysno in all_sysnos:
        b = base_map.get(sysno)
        t = target_map.get(sysno)
        if b is None or t is None:
            state_transitions.append(
                {
                    "sysno": sysno,
                    "name": (t or b).name,
                    "base_status": b.status if b else "ABSENT",
                    "target_status": t.status if t else "ABSENT",
                }
            )
            continue

        if b.status != t.status:
            state_transitions.append(
                {
                    "sysno": sysno,
                    "name": t.name,
                    "base_status": b.status,
                    "target_status": t.status,
                    "base_handler": b.sy_call_hex,
                    "target_handler": t.sy_call_hex,
                }
            )

        if b.sy_call != t.sy_call:
            handler_shifts.append(
                {
                    "sysno": sysno,
                    "name": t.name,
                    "subsystem": t.subsystem,
                    "base_handler": b.sy_call_hex,
                    "target_handler": t.sy_call_hex,
                    "delta": t.sy_call - b.sy_call,
                }
            )

        if b.flags != t.flags:
            flag_changes.append(
                {
                    "sysno": sysno,
                    "name": t.name,
                    "base_flags": b.flag_names,
                    "target_flags": t.flag_names,
                }
            )

        if b.narg != t.narg:
            narg_changes.append(
                {
                    "sysno": sysno,
                    "name": t.name,
                    "base_narg": b.narg,
                    "target_narg": t.narg,
                }
            )

    return {
        "base_image": base.file_path,
        "target_image": target.file_path,
        "base_sha256": base.sha256,
        "target_sha256": target.sha256,
        "state_transitions": state_transitions,
        "flag_changes": flag_changes,
        "narg_changes": narg_changes,
        "handler_pointer_deltas": handler_shifts,
    }


def format_markdown_report(report: SysentAuditReport) -> str:
    lines = [
        f"# FreeBSD / Orbis OS `sysent` Boundary Audit: `{os.path.basename(report.file_path)}`",
        "",
        "## Table Metadata & Summary",
        f"- **SHA-256:** `{report.sha256}`",
        f"- **Table File Offset:** `{report.table_offset}`",
        f"- **Entries Parsed:** `{report.entry_count}` (`{SYSENT_STRUCT_SIZE}` bytes/entry)",
        f"- **Active Handlers:** `{report.summary['active_handlers']}`",
        f"- **Nosys Stubs:** `{report.summary['nosys_stubs']}`",
        f"- **Capsicum-Enabled (`SYF_CAPENABLED`):** `{report.summary['capsicum_enabled']}`",
        f"- **Boundary / Integrity Findings:** `{report.summary['total_findings']}`",
        "",
        "## Boundary & Integrity Findings",
    ]

    if not report.boundary_findings:
        lines.append("- No boundary exposure or pointer integrity anomalies detected.")
    else:
        lines.append("| Sysno | Name | Subsystem | Handler (`sy_call`) | Flags | Findings |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for item in report.boundary_findings:
            flags_str = ", ".join(item["flags"]) if item["flags"] else "NONE"
            findings_str = "; ".join(item["findings"])
            lines.append(
                f"| `{item['sysno']}` | `{item['name']}` | `{item['subsystem']}` | "
                f"`{item['sy_call']}` | `{flags_str}` | {findings_str} |"
            )

    lines.extend(
        [
            "",
            "## Parsed `sysent` Entries",
            "| Sysno | Name | Narg | Handler (`sy_call`) | Flags | Status |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for e in report.entries:
        flags_str = ", ".join(e.flag_names) if e.flag_names else "NONE"
        lines.append(
            f"| `{e.sysno}` | `{e.name}` | `{e.narg}` | `{e.sy_call_hex}` | `{flags_str}` | `{e.status}` |"
        )

    return "\n".join(lines)


def _parse_int(value: str) -> int:
    return int(value, 0)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="FreeBSD / Orbis OS Kernel `sysent` Table & Syscall Boundary Auditor"
    )
    parser.add_argument("image", help="Path to kernel dump or ELF64 kernel image")
    parser.add_argument(
        "--offset",
        type=_parse_int,
        default=None,
        help="File offset of `sysent` table (hex 0x... or decimal; auto-detected from ELF64 symtab if omitted)",
    )
    parser.add_argument(
        "--count",
        type=_parse_int,
        default=None,
        help="Number of `struct sysent` entries to parse (e.g., 678)",
    )
    parser.add_argument(
        "--nosys-addr",
        type=_parse_int,
        default=None,
        help="Explicit canonical virtual address of `nosys` stub handler",
    )
    parser.add_argument(
        "--diff",
        dest="diff_target",
        default="",
        help="Optional second kernel image/dump for differential `sysent` comparison",
    )
    parser.add_argument(
        "--diff-offset",
        type=_parse_int,
        default=None,
        help="File offset of `sysent` table in --diff target image",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="",
        help="Write report to file instead of stdout",
    )
    args = parser.parse_args()

    base_report = audit_sysent_table(
        args.image,
        offset=args.offset,
        count=args.count,
        nosys_addr=args.nosys_addr,
    )

    if args.diff_target:
        target_offset = args.diff_offset if args.diff_offset is not None else args.offset
        target_report = audit_sysent_table(
            args.diff_target,
            offset=target_offset,
            count=args.count,
            nosys_addr=args.nosys_addr,
        )
        delta = diff_sysent_reports(base_report, target_report)
        if args.format == "json":
            rendered = json.dumps(delta, indent=2)
        else:
            lines = [
                "# Differential `sysent` Table Comparison",
                f"- **Base:** `{delta['base_image']}` (`{delta['base_sha256'][:16]}...`)",
                f"- **Target:** `{delta['target_image']}` (`{delta['target_sha256'][:16]}...`)",
                f"- **State Transitions ({len(delta['state_transitions'])}):**",
            ]
            for tr in delta["state_transitions"]:
                lines.append(
                    f"  - `[{tr['sysno']}] {tr['name']}`: `{tr['base_status']}` -> `{tr['target_status']}`"
                )
            lines.append(f"- **Flag Changes ({len(delta['flag_changes'])}):**")
            for fc in delta["flag_changes"]:
                lines.append(
                    f"  - `[{fc['sysno']}] {fc['name']}`: `{fc['base_flags']}` -> `{fc['target_flags']}`"
                )
            lines.append(f"- **Argument Count Changes ({len(delta['narg_changes'])}):**")
            for nc in delta["narg_changes"]:
                lines.append(
                    f"  - `[{nc['sysno']}] {nc['name']}`: `narg {nc['base_narg']}` -> `narg {nc['target_narg']}`"
                )
            lines.append(f"- **Handler Pointer Deltas ({len(delta['handler_pointer_deltas'])}):**")
            for hd in delta["handler_pointer_deltas"]:
                lines.append(
                    f"  - `[{hd['sysno']}] {hd['name']}`: `{hd['base_handler']}` -> "
                    f"`{hd['target_handler']}` (delta=`{hd['delta']:+d}`)"
                )
            rendered = "\n".join(lines)
    else:
        if args.format == "json":
            rendered = json.dumps(asdict(base_report), indent=2)
        else:
            rendered = format_markdown_report(base_report)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as out_f:
            out_f.write(rendered + "\n")
    else:
        print(rendered)

    return 0


if __name__ == "__main__":
    sys.exit(main())
