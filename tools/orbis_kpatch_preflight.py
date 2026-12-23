#!/usr/bin/env python3
"""Pre-flight static auditor for Orbis OS kernel offset tables and compiled kpatch blobs.

Validates firmware offset tables and compiled .bin outputs before hardware testing
under ISO/IEC 29147 and ISO/IEC 30111 to prevent cross-firmware mismatches,
uninitialized 0xDEADC0DE sentinels, and misaligned sysent slot calculations.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional

SYSENT_ENTRY_SIZE = 0x30
KNOWN_SYSENT_BASES: Dict[str, int] = {
    "13.04": 0x01102340,
    "14.00": 0x01102B70,
    "14.02": 0x01102B70,
    "14.04": 0x01102B70,
    "14.05": 0x01102B70,
}

# Verified 14.04 / 14.05 kpatch anchor expectations relative to kernel base
EXPECTED_ANCHORS_BY_FW: Dict[str, Dict[str, int]] = {
    "14.04": {
        "xfast_syscall_off": 0x1C0,
        "sysent_11_off": 0x01102D80,
    },
    "14.05": {
        "xfast_syscall_off": 0x1C0,
        "sysent_11_off": 0x01102D80,
    },
}

# Firmwares released without corroborated decrypted retail kernel dumps in this repo
UNVERIFIED_FIRMWARES = {"14.05"}

SENTINEL_BAD_VALUE = 0xDEADC0DE


@dataclass
class AuditFinding:
    severity: str
    code: str
    detail: str


@dataclass
class PreflightReport:
    target: str
    firmware: str
    status: str
    findings: List[AuditFinding]
    metrics: Dict[str, object]


def parse_hen_offsets_c(source: str) -> Dict[str, int]:
    """Parse `.FIELD = 0xHEX` entries from a ps4-hen kpayload offsets C file."""
    return {
        m.group(1): int(m.group(2), 16)
        for m in re.finditer(r"\.([A-Za-z0-9_]+)\s*=\s*(0x[0-9a-fA-F]+)", source)
    }


def parse_kpatch_writes(source: str) -> List[Dict[str, object]]:
    """Extract write8/16/32/64(kbase, offset, val) calls and named constants."""
    constants: Dict[str, int] = {
        m.group(1): int(m.group(2), 16)
        for m in re.finditer(r"\bconst\s+u64\s+([A-Za-z0-9_]+)\s*=\s*(0x[0-9a-fA-F]+)\s*;", source)
    }
    writes: List[Dict[str, object]] = []
    pattern = re.compile(
        r"\bwrite(8|16|32|64)\s*\(\s*kbase\s*,\s*([^,]+?)\s*,\s*([^)]+?)\s*\)\s*;"
    )
    for m in pattern.finditer(source):
        width = int(m.group(1))
        off_expr = m.group(2).strip()
        val_expr = m.group(3).strip()
        offset: Optional[int] = None
        if re.fullmatch(r"0x[0-9a-fA-F]+", off_expr):
            offset = int(off_expr, 16)
        elif off_expr in constants:
            offset = constants[off_expr]
        elif "+" in off_expr:
            parts = [p.strip() for p in off_expr.split("+", 1)]
            if parts[0] in constants and re.fullmatch(r"0x[0-9a-fA-F]+", parts[1]):
                offset = constants[parts[0]] + int(parts[1], 16)
        writes.append(
            {
                "width_bits": width,
                "offset_expr": off_expr,
                "offset": offset,
                "value_expr": val_expr,
            }
        )
    return writes


def audit_hen_offsets(source: str, firmware: str, target_name: str) -> PreflightReport:
    """Audit a ps4-hen style offsets C file for sentinel and alignment issues."""
    entries = parse_hen_offsets_c(source)
    findings: List[AuditFinding] = []

    if firmware in UNVERIFIED_FIRMWARES:
        findings.append(
            AuditFinding(
                "ERROR",
                "UNVERIFIED_FW_TARGET",
                f"FW {firmware} lacks corroborated kernel dump offsets in this repo; "
                "refusing blind offset reuse under ISO/IEC 29147.",
            )
        )

    if not entries:
        findings.append(
            AuditFinding("ERROR", "EMPTY_TABLE", "No struct kpayload_offsets entries found.")
        )

    dead_keys = [k for k, v in entries.items() if v == SENTINEL_BAD_VALUE]
    if dead_keys:
        findings.append(
            AuditFinding(
                "WARN",
                "SENTINEL_DEADC0DE",
                f"{len(dead_keys)} field(s) use 0xDEADC0DE placeholder: {', '.join(dead_keys)}",
            )
        )

    sysent_addr = entries.get("SYSENT_addr")
    expected_sysent = KNOWN_SYSENT_BASES.get(firmware)
    if sysent_addr is not None and expected_sysent is not None and sysent_addr != expected_sysent:
        findings.append(
            AuditFinding(
                "ERROR",
                "SYSENT_MISMATCH",
                f"SYSENT_addr={sysent_addr:#x} does not match expected {expected_sysent:#x} for {firmware}.",
            )
        )

    xfast = entries.get("XFAST_SYSCALL_addr")
    if xfast is not None and xfast != 0x1C0:
        findings.append(
            AuditFinding("WARN", "XFAST_UNEXPECTED", f"XFAST_SYSCALL_addr={xfast:#x} (expected 0x1c0).")
        )

    status = "FAIL" if any(f.severity == "ERROR" for f in findings) else "PASS"
    return PreflightReport(
        target=target_name,
        firmware=firmware,
        status=status,
        findings=findings,
        metrics={"entry_count": len(entries), "dead_sentinel_count": len(dead_keys)},
    )


def audit_kpatch_c_and_bin(
    c_path: Path, firmware: str, bin_path: Optional[Path] = None
) -> PreflightReport:
    """Audit a standalone kpatch C source and optionally its compiled .bin output."""
    source = c_path.read_text(encoding="utf-8")
    findings: List[AuditFinding] = []

    constants = {
        m.group(1): int(m.group(2), 16)
        for m in re.finditer(r"\bconst\s+u64\s+([A-Za-z0-9_]+)\s*=\s*(0x[0-9a-fA-F]+)\s*;", source)
    }
    writes = parse_kpatch_writes(source)
    if firmware in UNVERIFIED_FIRMWARES:
        findings.append(
            AuditFinding(
                "ERROR",
                "UNVERIFIED_FW_TARGET",
                f"FW {firmware} lacks corroborated kernel dump offsets in this repo; "
                "refusing blind kpatch application under ISO/IEC 29147.",
            )
        )

    if not writes:
        findings.append(AuditFinding("ERROR", "NO_WRITES", "No write8/16/32/64 operations found."))

    expected_anchors = EXPECTED_ANCHORS_BY_FW.get(firmware)
    if expected_anchors is not None:
        for key, expected in expected_anchors.items():
            actual = constants.get(key)
            if actual != expected:
                findings.append(
                    AuditFinding(
                        "ERROR",
                        "ANCHOR_MISMATCH",
                        f"{key}={actual!r} (expected {expected:#x} for FW {firmware}).",
                    )
                )

    sysent_base = KNOWN_SYSENT_BASES.get(firmware)
    sysent_11 = constants.get("sysent_11_off")
    if sysent_base is not None and sysent_11 is not None:
        delta = sysent_11 - sysent_base
        if delta != 11 * SYSENT_ENTRY_SIZE:
            findings.append(
                AuditFinding(
                    "ERROR",
                    "SYSENT_SLOT_MISALIGNED",
                    f"sysent_11_off={sysent_11:#x} is not 11 * 0x30 past {sysent_base:#x}.",
                )
            )

    bin_metrics: Dict[str, object] = {}
    if bin_path is not None:
        if not bin_path.exists():
            findings.append(AuditFinding("ERROR", "MISSING_BIN", f"Binary not found: {bin_path}"))
        else:
            blob = bin_path.read_bytes()
            bin_metrics = {
                "bin_size_bytes": len(blob),
                "bin_sha256": hashlib.sha256(blob).hexdigest(),
                "ends_with_ret": len(blob) > 0 and blob[-1] == 0xC3,
            }
            if len(blob) == 0 or blob[-1] != 0xC3:
                findings.append(
                    AuditFinding(
                        "ERROR",
                        "MISSING_RET_EPILOGUE",
                        f"{bin_path.name} does not terminate with x86_64 RET (0xc3).",
                    )
                )

    status = "FAIL" if any(f.severity == "ERROR" for f in findings) else "PASS"
    return PreflightReport(
        target=c_path.name,
        firmware=firmware,
        status=status,
        findings=findings,
        metrics={"write_count": len(writes), **bin_metrics},
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Static pre-flight auditor for Orbis OS kpatch sources and offset tables."
    )
    parser.add_argument("target", type=Path, help="Path to kpatch .c or ps4-hen offsets .c file")
    parser.add_argument("--fw", required=True, help="Target firmware string (e.g. 13.04, 14.02, 14.04)")
    parser.add_argument("--bin", type=Path, default=None, help="Optional compiled .bin path")
    parser.add_argument(
        "--mode",
        choices=["kpatch", "hen-offsets"],
        default="kpatch",
        help="Input file format",
    )
    args = parser.parse_args()

    if args.mode == "hen-offsets":
        report = audit_hen_offsets(args.target.read_text(encoding="utf-8"), args.fw, args.target.name)
    else:
        report = audit_kpatch_c_and_bin(args.target, args.fw, args.bin)

    payload = {
        "target": report.target,
        "firmware": report.firmware,
        "status": report.status,
        "metrics": report.metrics,
        "findings": [asdict(f) for f in report.findings],
    }
    print(json.dumps(payload, indent=2))
    return 0 if report.status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
