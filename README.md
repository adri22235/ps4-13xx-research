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
│       └── ci.yml                           # Automated unittest verification workflow (Python 3.11–3.13)
├── .gitignore                               # Python bytecode & cache exclusions
├── LICENSE                                  # MIT License
├── README.md                                # Architectural specification and CLI usage
├── tools/
│   ├── __init__.py
│   ├── orbis_elf_abi_auditor.py             # Zero-dependency ELF64 mitigation & differential symbol auditor
│   └── orbis_sysent_boundary_auditor.py     # Zero-dependency FreeBSD/Orbis LP64 `sysent` & syscall boundary auditor
└── tests/
    ├── __init__.py
    ├── test_auditor.py                      # Unit tests for ELF64 mitigation & symbol differential auditing
    └── test_sysent_auditor.py               # Unit tests for LP64 `sysent` table & Capsicum boundary auditing
```

---

## CLI Toolkits

### 1. `tools/orbis_elf_abi_auditor.py`

Standalone Python 3.11+ static ELF64 analyzer (zero external dependencies) for comparative firmware auditing across Orbis OS and FreeBSD revisions:

- **Program Header & Mitigation Inspection:** Evaluates `PT_LOAD` (`W^X` invariants), `PT_GNU_STACK` (`DEP/NX`), `PT_GNU_RELRO` + `DT_BIND_NOW` (`FULL_RELRO` vs. `PARTIAL_RELRO`), `ET_DYN` / `DF_1_PIE` (`PIE/ASLR`), and `__stack_chk_fail` / `__stack_chk_guard` (`STACK_CANARY`).
- **Dynamic Symbol Extraction:** Parses `.dynsym` and `.symtab` entries (`STT_FUNC`) to enumerate exported ABI entry points and external library imports (`DT_NEEDED`).
- **Differential Revision Comparison (`--diff`):** Computes added/removed exported functions, symbol address shifts, function byte-size deltas (`size_delta`), and mitigation state changes between two firmware revisions.

```bash
python3 tools/orbis_elf_abi_auditor.py path/to/module_1304.elf \
  --diff path/to/module_1402.elf \
  --format json \
  -o diff_1304_1402.json
```

### 2. `tools/orbis_sysent_boundary_auditor.py`

Standalone Python 3.11+ kernel syscall table auditor (zero external dependencies) for 48-byte LP64 `struct sysent` arrays in raw kernel dumps or ELF64 kernel images:

- **Automatic Symbol Resolution & Canonical Pointer Validation:** Locates `sysent` via ELF64 symbol tables (or explicit `--offset`), validates `0 <= sy_narg <= 8`, and flags non-canonical `sy_call` / `sy_systrace_args_func` pointers outside the upper-half x86_64 kernel virtual address space (`0xffff800000000000`–`0xffffffffffffffff`).
- **Capsicum & Locking Boundary Auditing:** Flags sensitive subsystem syscalls (`ioctl`, `execve`, `__sysctl`, `__semctl`, `shmctl`, `sys_dynlib_load_prx`, `sys_mdbg_service`) exposed with `SYF_CAPENABLED` (`0x01`) or unserialized `SYF_NOLOCK` (`0x02`) flags.
- **Differential `sysent` Revision Analysis (`--diff`):** Tracks `NOSYS_STUB` <-> `ACTIVE` transitions, capability flag hardening (`SYF_CAPENABLED` removals), argument count changes, and handler pointer shifts across firmware builds.

```bash
python3 tools/orbis_sysent_boundary_auditor.py path/to/kernel_1304.elf \
  --diff path/to/kernel_1402.elf \
  --format markdown
```

---

## Verification & Testing

Run the full automated unit test suite from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

---

## Coordinated Vulnerability Disclosure Policy

All research artifacts in this repository are published strictly for defensive systems engineering, mitigation verification, and academic root-cause analysis under **ISO/IEC 29147** and **ISO/IEC 30111**. No weaponized exploit payloads, circumvention utilities, or proprietary copyrighted firmware images are hosted in this repository.
