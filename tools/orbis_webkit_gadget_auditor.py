#!/usr/bin/env python3
"""Zero-dependency ELF64 WebKit ROP-surface & gadget RVA auditor for Orbis OS.

Audits executable PT_LOAD (PF_X) segments of decrypted libSceNKWebKit.sprx
binaries, verifies that gadget RVA dictionaries (e.g., webkit_gadgets_1405.js)
resolve strictly inside executable segments with matching x86-64 machine-code
sequences, and computes differential gadget-surface shifts across firmware builds
under ISO/IEC 29147 and ISO/IEC 30111.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EM_X86_64 = 62
PT_LOAD = 1
PF_X = 0x1
PF_R = 0x4


def _rex_pop_variants(opcode: int) -> Tuple[bytes, ...]:
    """Return canonical + extended REX.B=1 encodings for `pop r8..r15; ret`."""
    return tuple(bytes([rex, opcode, 0xC3]) for rex in (0x41, 0x43, 0x45, 0x47, 0x49, 0x4B, 0x4D, 0x4F))


@dataclass(frozen=True)
class GadgetSpec:
    name: str
    primary_patterns: Tuple[bytes, ...]
    accepted_patterns: Tuple[bytes, ...]
    mnemonic: str


GADGET_SPECS: Tuple[GadgetSpec, ...] = (
    GadgetSpec("wk_RET", (b"\xc3",), (b"\xc3",), "ret"),
    GadgetSpec("wk_LEAVE_RET", (b"\xc9\xc3",), (b"\xc9\xc3",), "leave; ret"),
    GadgetSpec(
        "wk_XCHG_RAX_RSP_RET",
        (b"\x48\x94\xc3", b"\x4a\x94\xc3", b"\x4c\x94\xc3", b"\x4e\x94\xc3", b"\x48\x87\xc4\xc3", b"\x48\x87\xe0\xc3"),
        (b"\x48\x94\xc3", b"\x4a\x94\xc3", b"\x4c\x94\xc3", b"\x4e\x94\xc3", b"\x48\x87\xc4\xc3", b"\x48\x87\xe0\xc3"),
        "xchg rax, rsp; ret",
    ),
    GadgetSpec("wk_PUSH_RDX_POP_RSP_RET", (b"\x52\x5c\xc3",), (b"\x52\x5c\xc3",), "push rdx; pop rsp; ret"),
    GadgetSpec("wk_POP_RAX_RET", (b"\x58\xc3",), (b"\x58\xc3",), "pop rax; ret"),
    GadgetSpec("wk_POP_RBX_RET", (b"\x5b\xc3",), (b"\x5b\xc3",), "pop rbx; ret"),
    GadgetSpec("wk_POP_RCX_RET", (b"\x59\xc3",), (b"\x59\xc3",), "pop rcx; ret"),
    GadgetSpec("wk_POP_RDX_RET", (b"\x5a\xc3",), (b"\x5a\xc3",), "pop rdx; ret"),
    GadgetSpec("wk_POP_RSI_RET", (b"\x5e\xc3",), (b"\x5e\xc3",), "pop rsi; ret"),
    GadgetSpec("wk_POP_RDI_RET", (b"\x5f\xc3",), (b"\x5f\xc3",), "pop rdi; ret"),
    GadgetSpec("wk_POP_RBP_RET", (b"\x5d\xc3",), (b"\x5d\xc3",), "pop rbp; ret"),
    GadgetSpec("wk_POP_RSP_RET", (b"\x5c\xc3",), (b"\x5c\xc3",), "pop rsp; ret"),
    GadgetSpec("wk_POP_R8_RET", (b"\x41\x58\xc3",), _rex_pop_variants(0x58), "pop r8; ret"),
    GadgetSpec("wk_POP_R9_RET", _rex_pop_variants(0x59), _rex_pop_variants(0x59), "pop r9; ret"),
    GadgetSpec("wk_POP_R12_RET", (b"\x41\x5c\xc3",), _rex_pop_variants(0x5C), "pop r12; ret"),
    GadgetSpec("wk_POP_R13_RET", _rex_pop_variants(0x5D), _rex_pop_variants(0x5D), "pop r13; ret"),
    GadgetSpec("wk_POP_R14_RET", (b"\x41\x5e\xc3",), _rex_pop_variants(0x5E), "pop r14; ret"),
    GadgetSpec("wk_POP_R15_RET", (b"\x41\x5f\xc3",), _rex_pop_variants(0x5F), "pop r15; ret"),
    GadgetSpec("wk_MOV_RAX_RDI_RET", (b"\x48\x89\xf8\xc3",), (b"\x48\x89\xf8\xc3",), "mov rax, rdi; ret"),
    GadgetSpec("wk_MOV_RDX_RAX_RET", (b"\x48\x89\xc2\xc3",), (b"\x48\x89\xc2\xc3",), "mov rdx, rax; ret"),
    GadgetSpec("wk_MOV_QWORD_RDI_RAX_RET", (b"\x48\x89\x07\xc3",), (b"\x48\x89\x07\xc3",), "mov [rdi], rax; ret"),
    GadgetSpec("wk_MOV_RAX_QWORD_RAX_RET", (b"\x48\x8b\x00\xc3",), (b"\x48\x8b\x00\xc3",), "mov rax, [rax]; ret"),
    GadgetSpec("wk_MOV_RAX_QWORD_RDI_RET", (b"\x48\x8b\x07\xc3",), (b"\x48\x8b\x07\xc3",), "mov rax, [rdi]; ret"),
    GadgetSpec("wk_ADD_RAX_RCX_RET", (b"\x48\x01\xc8\xc3",), (b"\x48\x01\xc8\xc3",), "add rax, rcx; ret"),
    GadgetSpec("wk_SUB_RAX_RCX_RET", (b"\x48\x29\xc8\xc3",), (b"\x48\x29\xc8\xc3",), "sub rax, rcx; ret"),
    GadgetSpec("wk_XOR_RAX_RAX_RET", (b"\x48\x31\xc0\xc3",), (b"\x48\x31\xc0\xc3",), "xor rax, rax; ret"),
    GadgetSpec("wk_INC_RAX_RET", (b"\x48\xff\xc0\xc3",), (b"\x48\xff\xc0\xc3",), "inc rax; ret"),
    GadgetSpec("wk_JMP_RAX", (b"\xff\xe0",), (b"\xff\xe0",), "jmp rax"),
    GadgetSpec("wk_CALL_RAX", (b"\xff\xd0",), (b"\xff\xd0",), "call rax"),
    GadgetSpec("wk_JMP_RCX", (b"\xff\xe1",), (b"\xff\xe1",), "jmp rcx"),
    GadgetSpec(
        "wk_POP_R13_POP_R14_POP_R15_RET",
        (b"\x41\x5d\x41\x5e\x41\x5f\xc3",),
        (b"\x41\x5d\x41\x5e\x41\x5f\xc3",),
        "pop r13; pop r14; pop r15; ret",
    ),
    GadgetSpec("wk_POP_RBX_POP_RBP_RET", (b"\x5b\x5d\xc3",), (b"\x5b\x5d\xc3",), "pop rbx; pop rbp; ret"),
)

SPEC_BY_NAME: Dict[str, GadgetSpec] = {spec.name: spec for spec in GADGET_SPECS}


@dataclass
class ExecSegment:
    index: int
    file_offset: int
    vaddr: int
    filesz: int
    memsz: int


@dataclass
class GadgetMatchSummary:
    name: str
    mnemonic: str
    count: int
    first_rva: Optional[int]
    first_file_offset: Optional[int]
    matched_bytes: Optional[str]


@dataclass
class GadgetSurfaceReport:
    binary_path: str
    sha256: str
    file_size: int
    exec_segments: List[ExecSegment]
    gadgets: Dict[str, GadgetMatchSummary]


@dataclass
class GadgetCheckFinding:
    name: str
    status: str
    rva: Optional[int]
    detail: str


@dataclass
class GadgetVerificationReport:
    js_path: str
    binary_path: str
    binary_sha256: str
    status: str
    passed: int
    failed: int
    absent_confirmed: int
    findings: List[GadgetCheckFinding]


def extract_executable_segments(data: bytes, label: str = "<memory>") -> List[ExecSegment]:
    """Validate ELF64 x86_64 header and return all PT_LOAD PF_X segments."""
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        raise ValueError(f"{label}: Not a valid ELF binary")
    if data[4] != ELFCLASS64 or data[5] != ELFDATA2LSB:
        raise ValueError(f"{label}: Expected 64-bit little-endian ELF")

    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != EM_X86_64:
        raise ValueError(f"{label}: Expected EM_X86_64 (0x3e), got 0x{e_machine:x}")

    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)

    segments: List[ExecSegment] = []
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if off + 56 > len(data):
            break
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_type == PT_LOAD and (p_flags & PF_X) and p_filesz > 0:
            segments.append(
                ExecSegment(
                    index=idx,
                    file_offset=p_offset,
                    vaddr=p_vaddr,
                    filesz=p_filesz,
                    memsz=p_memsz,
                )
            )
    if not segments:
        raise ValueError(f"{label}: No executable PT_LOAD (PF_X) segments found")
    return segments


def rva_to_exec_file_offset(segments: List[ExecSegment], rva: int, length: int = 1) -> Optional[int]:
    """Map an RVA into a file offset if [rva, rva + length) lies inside an executable PT_LOAD segment."""
    if rva < 0:
        return None
    for seg in segments:
        if seg.vaddr <= rva and rva + length <= seg.vaddr + seg.filesz:
            return seg.file_offset + (rva - seg.vaddr)
    return None


def _count_occurrences(buf: bytes, pat: bytes) -> Tuple[int, Optional[int]]:
    count = 0
    first_pos: Optional[int] = None
    idx = 0
    while True:
        pos = buf.find(pat, idx)
        if pos == -1:
            break
        if first_pos is None:
            first_pos = pos
        count += 1
        idx = pos + 1
    return count, first_pos


def scan_gadget_surface_bytes(data: bytes, label: str = "<memory>") -> GadgetSurfaceReport:
    """Scan executable PT_LOAD segments of an ELF64 byte buffer for GADGET_SPECS."""
    segments = extract_executable_segments(data, label=label)
    sha256 = hashlib.sha256(data).hexdigest()

    gadgets: Dict[str, GadgetMatchSummary] = {}
    for spec in GADGET_SPECS:
        total_count = 0
        best_rva: Optional[int] = None
        best_file_off: Optional[int] = None
        best_pat: Optional[bytes] = None

        for seg in segments:
            seg_end = min(len(data), seg.file_offset + seg.filesz)
            if seg.file_offset >= seg_end:
                continue
            seg_bytes = data[seg.file_offset:seg_end]
            for pat in spec.primary_patterns:
                cnt, first_pos = _count_occurrences(seg_bytes, pat)
                total_count += cnt
                if first_pos is not None:
                    cand_rva = seg.vaddr + first_pos
                    if best_rva is None or cand_rva < best_rva:
                        best_rva = cand_rva
                        best_file_off = seg.file_offset + first_pos
                        best_pat = pat

        gadgets[spec.name] = GadgetMatchSummary(
            name=spec.name,
            mnemonic=spec.mnemonic,
            count=total_count,
            first_rva=best_rva,
            first_file_offset=best_file_off,
            matched_bytes=best_pat.hex() if best_pat else None,
        )

    return GadgetSurfaceReport(
        binary_path=label,
        sha256=sha256,
        file_size=len(data),
        exec_segments=segments,
        gadgets=gadgets,
    )


def scan_gadget_surface(binary_path: Path) -> GadgetSurfaceReport:
    """Scan an ELF64 file on disk for executable PT_LOAD gadget RVAs."""
    data = binary_path.read_bytes()
    return scan_gadget_surface_bytes(data, label=str(binary_path.resolve()))


def parse_webkit_gadgets_js(js_text: str) -> Tuple[Dict[str, Optional[int]], Dict[str, object]]:
    """Parse `wk_*` hex/null entries and forensic metadata from a webkit_gadgets_*.js file."""
    gadgets: Dict[str, Optional[int]] = {}
    for m in re.finditer(r"\b(wk_[A-Za-z0-9_]+)\s*:\s*(0x[0-9a-fA-F]+|null)\b", js_text):
        key, raw_val = m.group(1), m.group(2)
        gadgets[key] = None if raw_val == "null" else int(raw_val, 16)

    metadata: Dict[str, object] = {}
    for m in re.finditer(
        r"\b(target_firmware|orbis_build_id|webkit_branch|binary_source|binary_sha256|address_space)\s*:\s*['\"]([^'\"]+)['\"]",
        js_text,
    ):
        metadata[m.group(1)] = m.group(2)
    for m in re.finditer(r"\b(pt_load_rx_file_offset|pt_load_rx_filesz)\s*:\s*(0x[0-9a-fA-F]+|\d+)\b", js_text):
        val = m.group(2)
        metadata[m.group(1)] = int(val, 16) if val.startswith("0x") else int(val, 10)
    return gadgets, metadata


def verify_gadgets_against_binary(
    js_path: Path,
    binary_path: Path,
    file_bias: int = 0,
) -> GadgetVerificationReport:
    """Verify every `wk_*` entry in a JS table against executable PT_LOAD segments."""
    js_text = js_path.read_text(encoding="utf-8")
    js_gadgets, metadata = parse_webkit_gadgets_js(js_text)
    data = binary_path.read_bytes()
    segments = extract_executable_segments(data, label=str(binary_path))
    actual_sha256 = hashlib.sha256(data).hexdigest()

    findings: List[GadgetCheckFinding] = []
    passed = 0
    failed = 0
    absent_confirmed = 0

    declared_sha = metadata.get("binary_sha256")
    if isinstance(declared_sha, str) and declared_sha.lower() != actual_sha256.lower():
        failed += 1
        findings.append(
            GadgetCheckFinding(
                name="binary_sha256",
                status="FAIL",
                rva=None,
                detail=f"Metadata SHA-256 {declared_sha} does not match binary {actual_sha256}",
            )
        )

    if not js_gadgets:
        failed += 1
        findings.append(
            GadgetCheckFinding(
                name="table_entries",
                status="FAIL",
                rva=None,
                detail="No wk_* gadget entries found in JS file",
            )
        )

    surface: Optional[GadgetSurfaceReport] = None
    for name, raw_val in js_gadgets.items():
        spec = SPEC_BY_NAME.get(name)
        if spec is None:
            findings.append(
                GadgetCheckFinding(name=name, status="WARN", rva=raw_val, detail="Unrecognized gadget key")
            )
            continue

        if raw_val is None:
            if surface is None:
                surface = scan_gadget_surface_bytes(data, label=str(binary_path))
            found_count = surface.gadgets[name].count
            if found_count == 0:
                absent_confirmed += 1
                findings.append(
                    GadgetCheckFinding(
                        name=name,
                        status="ABSENT_CONFIRMED",
                        rva=None,
                        detail=f"Confirmed 0 occurrences of `{spec.mnemonic}` in PT_LOAD PF_X",
                    )
                )
            else:
                failed += 1
                findings.append(
                    GadgetCheckFinding(
                        name=name,
                        status="FAIL",
                        rva=None,
                        detail=f"JS entry is null, but binary has {found_count} match(es) in PT_LOAD PF_X",
                    )
                )
            continue

        rva = raw_val - file_bias
        max_len = max(len(p) for p in spec.accepted_patterns)
        file_off = rva_to_exec_file_offset(segments, rva, length=min(len(p) for p in spec.accepted_patterns))
        if file_off is None or file_off >= len(data):
            failed += 1
            findings.append(
                GadgetCheckFinding(
                    name=name,
                    status="OUTSIDE_EXECUTABLE_PT_LOAD",
                    rva=rva,
                    detail=f"Adjusted RVA 0x{rva:x} (raw 0x{raw_val:x}) is outside executable PT_LOAD segments",
                )
            )
            continue

        slice_bytes = data[file_off:file_off + max_len]
        matched = next((p for p in spec.accepted_patterns if slice_bytes.startswith(p)), None)
        if matched is None:
            failed += 1
            findings.append(
                GadgetCheckFinding(
                    name=name,
                    status="BYTE_MISMATCH",
                    rva=rva,
                    detail=(
                        f"At RVA 0x{rva:x} (file 0x{file_off:x}), found {slice_bytes.hex()}, "
                        f"expected one of {[p.hex() for p in spec.accepted_patterns]}"
                    ),
                )
            )
            continue

        passed += 1
        findings.append(
            GadgetCheckFinding(
                name=name,
                status="PASS",
                rva=rva,
                detail=f"Matched `{spec.mnemonic}` ({matched.hex()}) at RVA 0x{rva:08x} (file 0x{file_off:08x})",
            )
        )

    overall_status = "PASS" if failed == 0 else "FAIL"
    return GadgetVerificationReport(
        js_path=str(js_path),
        binary_path=str(binary_path),
        binary_sha256=actual_sha256,
        status=overall_status,
        passed=passed,
        failed=failed,
        absent_confirmed=absent_confirmed,
        findings=findings,
    )


def diff_gadget_surfaces(base: GadgetSurfaceReport, target: GadgetSurfaceReport) -> Dict[str, object]:
    """Compare executable PT_LOAD gadget counts and first RVAs between two ELF64 revisions."""
    deltas: List[Dict[str, object]] = []
    for spec in GADGET_SPECS:
        b = base.gadgets[spec.name]
        t = target.gadgets[spec.name]
        rva_delta: Optional[int] = None
        if b.first_rva is not None and t.first_rva is not None:
            rva_delta = t.first_rva - b.first_rva
        deltas.append(
            {
                "name": spec.name,
                "mnemonic": spec.mnemonic,
                "base_count": b.count,
                "target_count": t.count,
                "count_delta": t.count - b.count,
                "base_rva": f"0x{b.first_rva:08x}" if b.first_rva is not None else None,
                "target_rva": f"0x{t.first_rva:08x}" if t.first_rva is not None else None,
                "rva_delta": f"{rva_delta:+#x}" if rva_delta is not None else None,
            }
        )

    return {
        "base_binary": base.binary_path,
        "target_binary": target.binary_path,
        "base_sha256": base.sha256,
        "target_sha256": target.sha256,
        "base_rx_filesz": sum(s.filesz for s in base.exec_segments),
        "target_rx_filesz": sum(s.filesz for s in target.exec_segments),
        "deltas": deltas,
    }


def _format_markdown_surface(report: GadgetSurfaceReport) -> str:
    lines = [
        f"# WebKit Executable `PT_LOAD` Gadget Surface: `{Path(report.binary_path).name}`",
        f"- **SHA-256:** `{report.sha256}`",
        f"- **Size:** `{report.file_size}` bytes",
        "",
        "| Gadget | Mnemonic | Hits (`PF_X`) | First RVA | File Offset | Bytes |",
        "| :--- | :--- | ---: | :--- | :--- | :--- |",
    ]
    for g in report.gadgets.values():
        rva = f"`0x{g.first_rva:08x}`" if g.first_rva is not None else "`null`"
        foff = f"`0x{g.first_file_offset:08x}`" if g.first_file_offset is not None else "`—`"
        bhex = f"`{g.matched_bytes}`" if g.matched_bytes else "`—`"
        lines.append(f"| `{g.name}` | `{g.mnemonic}` | {g.count} | {rva} | {foff} | {bhex} |")
    return "\n".join(lines)


def _format_markdown_diff(diff: Dict[str, object]) -> str:
    lines = [
        "# Differential WebKit `PT_LOAD` Gadget Surface",
        f"- **Base:** `{diff['base_binary']}` (`{str(diff['base_sha256'])[:16]}...`, RX `{diff['base_rx_filesz']}` B)",
        f"- **Target:** `{diff['target_binary']}` (`{str(diff['target_sha256'])[:16]}...`, RX `{diff['target_rx_filesz']}` B)",
        "",
        "| Gadget | Mnemonic | Base Hits | Target Hits | Base RVA | Target RVA | Delta |",
        "| :--- | :--- | ---: | ---: | :--- | :--- | :--- |",
    ]
    for row in diff["deltas"]:  # type: ignore[index]
        b_rva = f"`{row['base_rva']}`" if row["base_rva"] else "`null`"
        t_rva = f"`{row['target_rva']}`" if row["target_rva"] else "`null`"
        r_del = f"`{row['rva_delta']}`" if row["rva_delta"] else "`—`"
        lines.append(
            f"| `{row['name']}` | `{row['mnemonic']}` | {row['base_count']} | {row['target_count']} | "
            f"{b_rva} | {t_rva} | {r_del} |"
        )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Static ELF64 PT_LOAD (PF_X) WebKit gadget RVA verifier & differential auditor"
    )
    parser.add_argument("binary", help="Path to primary ELF64 binary (e.g., libSceNKWebKit.sprx)")
    parser.add_argument("--diff", dest="diff_target", default="", help="Optional second ELF64 binary for diff")
    parser.add_argument("--verify-js", dest="verify_js", default="", help="Verify a webkit_gadgets_*.js file")
    parser.add_argument(
        "--file-bias",
        default="0",
        help="Optional file-offset bias to subtract from JS entries (e.g., 0x4000 for legacy 1402/1404 tables)",
    )
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("-o", "--output", default="", help="Write output report to file")
    args = parser.parse_args()

    file_bias = int(args.file_bias, 16) if args.file_bias.startswith("0x") else int(args.file_bias, 10)
    primary = Path(args.binary)

    exit_code = 0
    if args.verify_js:
        ver = verify_gadgets_against_binary(Path(args.verify_js), primary, file_bias=file_bias)
        exit_code = 0 if ver.status == "PASS" else 1
        if args.format == "json":
            rendered = json.dumps(asdict(ver), indent=2)
        else:
            lines = [
                f"# WebKit Gadget Table Verification: `{Path(ver.js_path).name}`",
                f"- **Status:** `{ver.status}` (passed={ver.passed}, absent_confirmed={ver.absent_confirmed}, failed={ver.failed})",
                f"- **Binary SHA-256:** `{ver.binary_sha256}`",
                "",
            ]
            for f in ver.findings:
                lines.append(f"- **[{f.status}]** `{f.name}`: {f.detail}")
            rendered = "\n".join(lines)
    elif args.diff_target:
        base_rep = scan_gadget_surface(primary)
        target_rep = scan_gadget_surface(Path(args.diff_target))
        diff = diff_gadget_surfaces(base_rep, target_rep)
        rendered = json.dumps(diff, indent=2) if args.format == "json" else _format_markdown_diff(diff)
    else:
        rep = scan_gadget_surface(primary)
        rendered = json.dumps(asdict(rep), indent=2) if args.format == "json" else _format_markdown_surface(rep)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
