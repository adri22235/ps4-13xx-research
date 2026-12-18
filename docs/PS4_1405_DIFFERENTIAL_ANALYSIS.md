# PS4 Firmware 14.05 Official Telemetry & Empirical Differential Analysis (`14.04 -> 14.05`)

**Research Lab:** García Casado Security Research (`@adri22235`)  
**Standards:** ISO/IEC 29147 (Coordinated Vulnerability Disclosure) & ISO/IEC 30111 (Vulnerability Handling & RCA)  
**Targets:** Orbis OS FW 14.04 (`J02702003`) vs. FW 14.05 (`J02702842` / `14.050.000` / SDK `14.050.001`)

---

## 1. Official Sony Release Telemetry (EU / US / JP Cross-Verified)

Queried directly from official Sony `ps4-updatelist.xml` endpoints (`feu01`, `fus01`, `fjp01`) on **2026-12-18** using [`tools/orbis_pup_manifest_auditor.py`](../tools/orbis_pup_manifest_auditor.py):

| Field | Value (EU / US / JP — 100% Global Parity) |
| :--- | :--- |
| **Public Release Date** | **2026-12-15** (shipped alongside PS5 `26.08-14.42.00`) |
| **Sony CDN Build Stamp** | `2026_1208` (**2026-12-08**, 7 days prior to public rollout) |
| **Orbis Build ID** | **`J02702842`** *(extracted from decrypted `libkernel_web.sprx`; 14.04 was `J02702003`)* |
| **Label / Version / SDK** | `14.05` / `14.050.000` / `14.050.001` |
| **Force Update Floor (`level0` / `level1`)** | `13.520.000` |
| **System PUP Size / MD5** | `504,153,600` bytes (`480.80 MiB`) / `9a72eb684eeaa2950c3c15b189e616eb` |
| **Recovery PUP Size / MD5** | `1,084,461,056` bytes (`1,034.22 MiB`) / `e6e51534cbb6ddf22a9a945ffef457a0` |
| **Official Changelog** | *"We've made some security fixes to the system software."* (zero user-facing features) |

---

## 2. Empirical Decrypted Userland Module Audit (`14.05 / J02702842`)

Verified directly against decrypted retail `14.05` userland modules (`1405.7z`) and cross-checked against the corroborated `13.04–14.04` `libSceNKWebKit.sprx` baseline (`48fa2ace61dfb4598f171fe9420a0b0f5ad965e124921819929838fc84ea16bb`):

| Decrypted Module | Size (B) | SHA-256 (`14.05`) | Build Branch / Status vs `14.04` |
| :--- | ---: | :--- | :--- |
| `libSceNKWebKit.sprx` | `70,501,808` | `6fc032d3252bff5dc7ac057b98d4bc72a8c22ebed7a9c894cef41b9e0bc8cb05` | **REBUILT (`+245,816 B`)** — moved from `1300.Neko.ORBIS.Dist` to **`1400.Neko.ORBIS.Dist`** |
| `libSceNKWebKitRequirements.sprx` | `3,093,360` | `fd1ec05b65c6afb68b2711a1ce80ee6fdcf25d9f0770963fe7862e93ec062700` | **REBUILT** — `E:/Silver/workspace/1400.PSReq.ORBIS.Dist/` |
| `libkernel_web.sprx` | `448,824` | `310ff4f108f415639285258dcea12729efab3cc7b7b8905a7d4d97e26f54a95a` | **SIZE MATCH (`+0 B`)** — build path `W:/Build/J02702842/...` |
| `libkernel.sprx` | `449,264` | `0188a7f990f32ba4ed9078f5bb7a106eb5162e652cfccdd78f2b5b0d8f05125e` | Build `J02702842` |
| `libc.sprx` | `1,388,944` | `10462926ff3840c93263ab56f4208f57d636f754d41169d5045f7ee7907d7e5e` | Build `J02702842` |
| `WebBrowserUIProcess.self` | `557,096` | `ec96570649bc69255adf91f3199e43e249eec468bec4b596e79860a7e1876312` | Build `J02702842` |
| `libSceWebKit2.sprx` | `63,664,272` | `6ec1384effb8b98e33e786f9e926ed5bdef75551b9668dbd9c126839930d92d5` | Legacy `1200.Manx.ORBIS.Dist` |
| `libSceWebKit2Secure.sprx` | `63,227,632` | `325c524d33be5531174e211d6b1a3b88532c80559d09f9d5991f002fbef8081a` | Legacy `1200.Manx.ORBIS.Dist` |

---

## 3. `libSceNKWebKit.sprx` Differential Findings (`1300.Neko.ORBIS.Dist` -> `1400.Neko.ORBIS.Dist`)

After shipping a byte-identical `libSceNKWebKit.sprx` (`70,255,992` B, `D:/Silver/workspace/1300.Neko.ORBIS.Dist/`) across **13.04, 13.50, 14.00, 14.02, and 14.04**, Sony promoted Neko WebKit in **14.05** to a newly compiled branch (`E:/Silver/workspace/1400.Neko.ORBIS.Dist/`):

### A. ELF64 `PT_LOAD` Segment Deltas
| Segment | `13.04–14.04` (`1300.Neko`) | `14.05` (`1400.Neko`) | Delta |
| :--- | :--- | :--- | :--- |
| **`PT_LOAD` 0 (`PF_R\|PF_X`, `0x5`)** | `vaddr=0x0`, `filesz=0x3A95E18` (`61,431,320 B`) | `vaddr=0x0`, `filesz=0x3AD0460` (`61,670,496 B`) | **`+0x3A648` (`+239,176 B`)** |
| **`PT_LOAD` 1 (`PF_R\|PF_W`, `0x6`)** | `vaddr=0x3CBC000`, `filesz=0x13668`, `memsz=0x40A68` | `vaddr=0x3CF8000`, `filesz=0x13698`, `memsz=0x40A88` | **`vaddr +0x3C000`, `filesz +0x30`, `memsz +0x20`** |

- Exported ABI surface and mitigation flags reported by `orbis_elf_abi_auditor.py` show **0 added/removed exports and 0 mitigation regressions**, while the `+239,176 B` executable segment growth invalidates all prior `13.04–14.04` internal code RVAs.

### B. Embedded Source-Path Patch Surface Diff (`720 -> 726` Source Paths)
Comparing normalized assertion/source paths between `1300.Neko.ORBIS.Dist` (`14.04`) and `1400.Neko.ORBIS.Dist` (`14.05`) isolates **8 added** and **2 removed** source paths — fingerprinting the exact WebKit security hardening backported into `14.05`:

- **JavaScriptCore — `ArgList` -> `MarkedVector` GC & Capacity Hardening:**
  - *Removed:* `Source/JavaScriptCore/runtime/ArgList.h` (+ `PrivateHeaders/JavaScriptCore/ArgList.h`)
  - *Added:* `Source/JavaScriptCore/runtime/MarkedVector.cpp`, `Source/JavaScriptCore/runtime/MarkedVector.h` (+ `PrivateHeaders/JavaScriptCore/MarkedVector.h`)
- **JavaScriptCore — Type-Confusion Guard Hardening:**
  - *Added:* `Source/JavaScriptCore/runtime/JSCast.h`
- **WTF — Container Bounds / Capacity Assertions:**
  - *Added:* `Source/WTF/wtf/Vector.h` (+ `Headers/wtf/Vector.h`)
- **WebCore — Image Decoder & Backing Store Memory Safety:**
  - *Added:* `Source/WebCore/platform/graphics/ImageBackingStore.h`
  - *Added:* `Source/WebCore/platform/image-decoders/png/PNGImageDecoder.cpp`

---

## 4. Kernel Status & Zero Blind-Write Policy (ISO/IEC 29147)

- The userland dump (`1405.7z`) does **not** contain a decrypted retail `kernel_1405.elf`.
- Until a decrypted retail `kernel_1405.elf` is audited directly with `orbis_elf_abi_auditor.py` and `orbis_sysent_boundary_auditor.py`, **no `14.04` kernel RVAs or kpatch blobs may be reused on `14.05`**. [`tools/orbis_kpatch_preflight.py`](../tools/orbis_kpatch_preflight.py) enforces this automatically (`UNVERIFIED_FW_TARGET`).

```bash
# Reproducible verification commands
python3 tools/orbis_pup_manifest_auditor.py --fetch eu us jp --format markdown
python3 tools/orbis_elf_abi_auditor.py path/to/webkit_1404.elf --diff path/to/webkit_1405.elf --format markdown
python3 -m unittest discover -s tests -v
```
