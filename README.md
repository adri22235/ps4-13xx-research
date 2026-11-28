# Orbis OS (13.04 / 14.00 / 14.02) Systems Architecture & Defensive Security Research

Open-source systems engineering and defensive security research repository maintained by **Adrián García Casado** (`@adri22235`, García Casado Security Research).

This repository documents FreeBSD-derived Orbis OS internals across system software revisions **13.04**, **14.00**, and **14.02**, focusing on privilege isolation boundaries, kernel/userland ABI invariants, exploit mitigation verification, and differential binary auditing aligned with **ISO/IEC 29147** (Vulnerability Disclosure) and **ISO/IEC 30111** (Vulnerability Handling Processes and Root-Cause Analysis).

---

## Architectural Scope & Research Matrix

| Subsystem Layer | Target Components | Defensive Audit Objectives |
| :--- | :--- | :--- |
| **Userland Runtime (Ring 3)** | WebKit / JavaScriptCore, `libkernel`, Capsicum capability sandbox | Memory-safety verification harnesses, heap lifecycle determinism, sandbox syscall filtering |
| **Kernel Core (Ring 0)** | FreeBSD-derived `sysent` dispatch table, SysV IPC, UFS2/PFS, VM subsystem | Privilege boundary auditing, TOCTOU lock-ordering verification, integer wrap-around assertions |
| **ABI & Binary Surface** | ELF64 executables, shared modules, System V AMD64 ABI call frames | 16-byte stack alignment (`RSP % 16 == 0`), `DEP/NX`, `PIE/ASLR`, `RELRO`, and stack canary verification |

---

## Repository Layout

```text
ps4-13xx-research/
├── .github/
│   └── workflows/
│       └── ci.yml                 # Automated unittest verification workflow
├── LICENSE                        # MIT License
├── README.md                      # Architectural specification and CLI usage
├── tools/
│   ├── __init__.py
│   └── orbis_elf_abi_auditor.py   # Zero-dependency ELF64 mitigation & differential symbol auditor
└── tests/
    ├── __init__.py
    └── test_auditor.py            # Automated unit test suite with synthetic ELF64 fixtures
```

---

## CLI Toolkit: `orbis_elf_abi_auditor.py`

`tools/orbis_elf_abi_auditor.py` is a standalone Python 3.11+ static ELF64 analyzer (zero external dependencies) designed for comparative firmware auditing across Orbis OS and FreeBSD revisions:

- **Program Header & Mitigation Inspection:** Evaluates `PT_LOAD` (`W^X` invariants), `PT_GNU_STACK` (`DEP/NX`), `PT_GNU_RELRO` + `DT_BIND_NOW` (`FULL_RELRO` vs. `PARTIAL_RELRO`), `ET_DYN` / `DF_1_PIE` (`PIE/ASLR`), and `__stack_chk_fail` / `__stack_chk_guard` (`STACK_CANARY`).
- **Dynamic Symbol Extraction:** Parses `.dynsym` and `.symtab` entries (`STT_FUNC`) to enumerate exported ABI entry points and external library imports (`DT_NEEDED`).
- **Differential Revision Comparison (`--diff`):** Computes added/removed exported functions, symbol address shifts, function byte-size deltas (`size_delta`), and mitigation state changes between two firmware revisions (e.g., `13.04` vs. `14.02`).

### Usage

Audit a single ELF64 binary and output a Markdown report:

```bash
python3 tools/orbis_elf_abi_auditor.py path/to/module_1304.elf --format markdown
```

Compare two firmware revisions (`13.04` baseline vs. `14.02` target) in JSON format:

```bash
python3 tools/orbis_elf_abi_auditor.py path/to/module_1304.elf \
  --diff path/to/module_1402.elf \
  --format json \
  -o diff_1304_1402.json
```

---

## Verification & Testing

Run the automated unit test suite from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

---

## Coordinated Vulnerability Disclosure Policy

All research artifacts in this repository are published strictly for defensive systems engineering, mitigation verification, and academic root-cause analysis under **ISO/IEC 29147** and **ISO/IEC 30111**. No weaponized exploit payloads, circumvention utilities, or proprietary copyrighted firmware images are hosted in this repository.
