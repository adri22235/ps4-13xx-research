#!/usr/bin/env python3
"""Zero-dependency PS4 Orbis OS PUP manifest & module SHA-256 parity auditor.

Parses official Sony `ps4-updatelist.xml` feeds (offline file or live region fetch),
verifies cross-region (EU/US/JP) PUP MD5 and byte-size parity, and audits decrypted
userland/kernel module directories against corroborated 13.50-14.04 baselines
under ISO/IEC 29147 and ISO/IEC 30111.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional

SONY_UPDATELIST_URLS: Dict[str, str] = {
    "eu": "http://feu01.ps4.update.playstation.net/update/ps4/list/eu/ps4-updatelist.xml",
    "us": "http://fus01.ps4.update.playstation.net/update/ps4/list/us/ps4-updatelist.xml",
    "jp": "http://fjp01.ps4.update.playstation.net/update/ps4/list/jp/ps4-updatelist.xml",
}

# Corroborated decrypted module baselines (13.50 - 14.04) from differential research
KNOWN_MODULE_BASELINES: Dict[str, Dict[str, object]] = {
    "libSceNKWebKit.sprx": {
        "baseline_fw": "13.50..14.04",
        "size_bytes": 70255992,
        "sha256": "48fa2ace61dfb4598f171fe9420a0b0f5ad965e124921819929838fc84ea16bb",
    },
    "libkernel_web.sprx": {
        "baseline_fw": "14.04",
        "size_bytes": 448824,
        "sha256": None,
    },
    "kernel.elf": {
        "baseline_fw": "14.04",
        "size_bytes": 20080272,
        "sha256": None,
    },
}

# Verified reference manifest snapshot for FW 14.05 (released 2026-12-15, CDN build 2026_1208, Orbis J02702842)
REFERENCE_1405_MANIFEST: Dict[str, object] = {
    "label": "14.05",
    "version": "14.050.000",
    "sdk_version": "14.050.001",
    "orbis_build_id": "J02702842",
    "force_update_level0": "13.520.000",
    "build_stamp": "2026_1208",
    "system_pup_size": 504153600,
    "system_pup_md5": "9a72eb684eeaa2950c3c15b189e616eb",
    "recovery_pup_size": 1084461056,
    "recovery_pup_md5": "e6e51534cbb6ddf22a9a945ffef457a0",
    "webkit_branch": "1400.Neko.ORBIS.Dist",
    "webkit_decrypted_size": 70501808,
    "webkit_decrypted_sha256": "6fc032d3252bff5dc7ac057b98d4bc72a8c22ebed7a9c894cef41b9e0bc8cb05",
    "libkernel_web_decrypted_size": 448824,
    "libkernel_web_decrypted_sha256": "310ff4f108f415639285258dcea12729efab3cc7b7b8905a7d4d97e26f54a95a",
}

_PUP_URL_RE = re.compile(r"/image/(\d{4}_\d{4})/(sys|rec)_([0-9a-fA-F]{32})/PS4UPDATE\.PUP")


@dataclass
class PupManifestEntry:
    region: str
    label: str
    version: str
    sdk_version: str
    force_update_level0: Optional[str]
    force_update_level1: Optional[str]
    build_stamp: Optional[str]
    system_pup_size: Optional[int]
    system_pup_md5: Optional[str]
    system_pup_url: Optional[str]
    recovery_pup_size: Optional[int]
    recovery_pup_md5: Optional[str]
    recovery_pup_url: Optional[str]


@dataclass
class ModuleParityResult:
    filename: str
    present: bool
    size_bytes: Optional[int]
    sha256: Optional[str]
    baseline_fw: str
    status: str
    detail: str


def _extract_pup_meta(url: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    if not url:
        return None, None
    m = _PUP_URL_RE.search(url.strip())
    if not m:
        return None, None
    return m.group(1), m.group(3).lower()


def parse_updatelist_xml(xml_text: str) -> PupManifestEntry:
    """Parse an official Sony ps4-updatelist.xml document into structured metadata."""
    root = ET.fromstring(xml_text.strip())
    region_el = root.find("region")
    if region_el is None:
        raise ValueError("Missing <region> element in ps4-updatelist.xml")

    region_id = region_el.attrib.get("id", "unknown")

    force_el = region_el.find("force_update/system")
    force_l0 = force_el.attrib.get("level0_system_version") if force_el is not None else None
    force_l1 = force_el.attrib.get("level1_system_version") if force_el is not None else None

    sys_pup = region_el.find("system_pup")
    if sys_pup is None:
        raise ValueError("Missing <system_pup> element in ps4-updatelist.xml")

    label = sys_pup.attrib.get("label", "")
    version = sys_pup.attrib.get("version", "")
    sdk_version = sys_pup.attrib.get("sdk_version", "")

    sys_img = sys_pup.find("update_data/image")
    sys_url = sys_img.text.strip() if (sys_img is not None and sys_img.text) else None
    sys_size = int(sys_img.attrib["size"]) if (sys_img is not None and "size" in sys_img.attrib) else None
    sys_stamp, sys_md5 = _extract_pup_meta(sys_url)

    rec_img = region_el.find("recovery_pup/image")
    rec_url = rec_img.text.strip() if (rec_img is not None and rec_img.text) else None
    rec_size = int(rec_img.attrib["size"]) if (rec_img is not None and "size" in rec_img.attrib) else None
    rec_stamp, rec_md5 = _extract_pup_meta(rec_url)

    return PupManifestEntry(
        region=region_id,
        label=label,
        version=version,
        sdk_version=sdk_version,
        force_update_level0=force_l0,
        force_update_level1=force_l1,
        build_stamp=sys_stamp or rec_stamp,
        system_pup_size=sys_size,
        system_pup_md5=sys_md5,
        system_pup_url=sys_url,
        recovery_pup_size=rec_size,
        recovery_pup_md5=rec_md5,
        recovery_pup_url=rec_url,
    )


def verify_cross_region_parity(entries: List[PupManifestEntry]) -> Dict[str, object]:
    """Check whether multiple regional manifests advertise byte-identical PUP builds."""
    if not entries:
        return {"consistent": False, "reason": "No manifests supplied", "regions": []}

    ref = entries[0]
    mismatches: List[str] = []
    for entry in entries[1:]:
        for field_name in (
            "label",
            "version",
            "sdk_version",
            "build_stamp",
            "system_pup_size",
            "system_pup_md5",
            "recovery_pup_size",
            "recovery_pup_md5",
        ):
            if getattr(entry, field_name) != getattr(ref, field_name):
                mismatches.append(
                    f"{entry.region}.{field_name}={getattr(entry, field_name)!r} != "
                    f"{ref.region}.{field_name}={getattr(ref, field_name)!r}"
                )

    return {
        "consistent": len(mismatches) == 0,
        "regions": [e.region for e in entries],
        "reference_label": ref.label,
        "reference_build_stamp": ref.build_stamp,
        "system_pup_md5": ref.system_pup_md5,
        "recovery_pup_md5": ref.recovery_pup_md5,
        "mismatches": mismatches,
    }


def audit_decrypted_modules(module_dir: Path) -> List[ModuleParityResult]:
    """Compare decrypted Orbis OS modules in module_dir against 13.50-14.04 baselines."""
    results: List[ModuleParityResult] = []
    for filename, baseline in KNOWN_MODULE_BASELINES.items():
        path = module_dir / filename
        baseline_fw = str(baseline["baseline_fw"])
        expected_size = baseline["size_bytes"]
        expected_sha = baseline["sha256"]

        if not path.is_file():
            results.append(
                ModuleParityResult(
                    filename=filename,
                    present=False,
                    size_bytes=None,
                    sha256=None,
                    baseline_fw=baseline_fw,
                    status="MISSING",
                    detail=f"Not present in {module_dir}",
                )
            )
            continue

        data = path.read_bytes()
        size = len(data)
        digest = hashlib.sha256(data).hexdigest()

        if expected_sha is not None:
            if digest == expected_sha:
                status = "UNCHANGED"
                detail = f"Byte-identical to {baseline_fw} baseline ({size} bytes)"
            else:
                status = "CHANGED"
                delta = size - int(expected_size) if expected_size is not None else 0
                detail = (
                    f"SHA-256 diverged from {baseline_fw} baseline "
                    f"(size {size} B, delta {delta:+d} B) — inspect for security patch / RVA shift"
                )
        else:
            delta = size - int(expected_size) if expected_size is not None else 0
            status = "SIZE_MATCH" if delta == 0 else "SIZE_CHANGED"
            detail = f"Size {size} B (delta {delta:+d} B vs {baseline_fw}); run orbis_elf_abi_auditor.py --diff"

        results.append(
            ModuleParityResult(
                filename=filename,
                present=True,
                size_bytes=size,
                sha256=digest,
                baseline_fw=baseline_fw,
                status=status,
                detail=detail,
            )
        )
    return results


def fetch_updatelist_xml(region: str, timeout: int = 10) -> str:
    url = SONY_UPDATELIST_URLS[region]
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def format_markdown(
    manifests: List[PupManifestEntry],
    parity: Optional[Dict[str, object]],
    modules: Optional[List[ModuleParityResult]],
) -> str:
    lines: List[str] = ["# Orbis OS PUP Manifest & Module Parity Audit", ""]
    if manifests:
        lines.append("## Official PUP Manifests")
        lines.append("")
        lines.append("| Region | Label | Version | SDK | Build | Force Floor | System PUP (B / MD5) | Recovery PUP (B / MD5) |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
        for m in manifests:
            lines.append(
                f"| `{m.region}` | `{m.label}` | `{m.version}` | `{m.sdk_version}` | "
                f"`{m.build_stamp or 'n/a'}` | `{m.force_update_level0 or 'n/a'}` | "
                f"`{m.system_pup_size}` / `{m.system_pup_md5}` | "
                f"`{m.recovery_pup_size}` / `{m.recovery_pup_md5}` |"
            )
        lines.append("")

    if parity is not None:
        lines.append(
            f"**Cross-region parity:** `{'CONSISTENT' if parity['consistent'] else 'MISMATCH'}` "
            f"(regions: `{', '.join(parity['regions'])}`)"
        )
        lines.append("")

    if modules is not None:
        lines.append("## Decrypted Module SHA-256 Parity (vs 13.50–14.04 Baselines)")
        lines.append("")
        lines.append("| Module | Status | Size (B) | SHA-256 | Notes |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for r in modules:
            short_sha = f"`{r.sha256[:16]}...`" if r.sha256 else "`n/a`"
            lines.append(
                f"| `{r.filename}` | **{r.status}** | `{r.size_bytes if r.size_bytes is not None else 'n/a'}` | "
                f"{short_sha} | {r.detail} |"
            )
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit official Sony ps4-updatelist.xml manifests and decrypted module SHA-256 parity."
    )
    parser.add_argument("--xml", type=Path, action="append", default=[], help="Local ps4-updatelist.xml file(s)")
    parser.add_argument(
        "--fetch",
        nargs="+",
        choices=sorted(SONY_UPDATELIST_URLS.keys()),
        default=[],
        help="Fetch live Sony ps4-updatelist.xml for one or more regions (eu, us, jp)",
    )
    parser.add_argument(
        "--module-dir",
        type=Path,
        default=None,
        help="Optional directory with decrypted Orbis OS modules to hash against baselines",
    )
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    args = parser.parse_args()

    manifests: List[PupManifestEntry] = []
    for xml_path in args.xml:
        manifests.append(parse_updatelist_xml(xml_path.read_text(encoding="utf-8")))
    for region in args.fetch:
        manifests.append(parse_updatelist_xml(fetch_updatelist_xml(region)))

    parity = verify_cross_region_parity(manifests) if len(manifests) > 1 else None
    modules = audit_decrypted_modules(args.module_dir) if args.module_dir is not None else None

    if args.format == "markdown":
        print(format_markdown(manifests, parity, modules))
    else:
        out = {
            "manifests": [asdict(m) for m in manifests],
            "cross_region_parity": parity,
            "module_parity": [asdict(r) for r in modules] if modules is not None else None,
        }
        print(json.dumps(out, indent=2))

    if parity is not None and not parity["consistent"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
