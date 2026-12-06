#!/usr/bin/env python3
"""Export compiled kpatch binary blobs to Base64 metadata for differential research.

Aligned with ISO/IEC 29147 and ISO/IEC 30111 reproducible artifact verification.
"""

import argparse
import base64
import hashlib
import json
from pathlib import Path


def export_blob(bin_path: Path, fw: str) -> dict:
    data = bin_path.read_bytes()
    return {
        "firmware": fw,
        "file": bin_path.name,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "k_shellcode_b64": base64.b64encode(data).decode("ascii"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Export a compiled .bin kpatch blob to Base64 + SHA-256 metadata."
    )
    parser.add_argument("bin_file", type=Path, help="Path to compiled .bin file")
    parser.add_argument("--fw", default="14.04", help="Target firmware label (default: 14.04)")
    args = parser.parse_args()

    result = export_blob(args.bin_file, args.fw)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
