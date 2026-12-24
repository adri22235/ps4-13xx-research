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

## 4. `libSceNKWebKit.sprx` ROP-Surface & Gadget RVA Map (`webkit_gadgets_1405.js`)

Because `1400.Neko.ORBIS.Dist` grew `PT_LOAD[0]` (`PF_R | PF_X`) by `+239,176 B`, [`webkit_gadgets_1405.js`](../webkit_gadgets_1405.js) catalogs all verified executable-segment virtual RVAs audited with [`tools/orbis_webkit_gadget_auditor.py`](../tools/orbis_webkit_gadget_auditor.py) (`PASS`: `31` verified RVAs + `1` confirmed absent):

- **Address-Space Correction vs. `14.02`/`14.04`:** In `libSceNKWebKit.sprx`, `PT_LOAD[0]` (`PF_R | PF_X`) begins at **file offset `0x4000`** with `vaddr = 0x0`. Prior files ([`webkit_gadgets_1402.js`](../webkit_gadgets_1402.js), [`webkit_gadgets_1404.js`](../webkit_gadgets_1404.js)) recorded raw file offsets (`RVA + 0x4000`) and placed `wk_XCHG_RAX_RSP_RET` at `0x3f755a8` inside non-executable `PT_SCE_DYNLIBDATA` (`memsz = 0`). [`webkit_gadgets_1405.js`](../webkit_gadgets_1405.js) stores strict `PT_LOAD[0]` virtual RVAs (`file_offset - 0x4000`).
- **Stack Pivot & System V AMD64 Register Coverage (`14.05` `PT_LOAD[0]` RX):**
  - `wk_XCHG_RAX_RSP_RET`: `null` (`0` occurrences of `xchg rax, rsp; ret` in `PT_LOAD[0]` RX across both `1300.Neko` and `1400.Neko`).
  - `wk_PUSH_RDX_POP_RSP_RET`: `0x02AE81CA` (`52 5c c3`, vs `0x02ABCCAA` in `13.04–14.04`, delta `+0x2B520`).
  - `wk_RET`: `0x00000032` (`+0x0` in CRT0 stub), `wk_LEAVE_RET`: `0x000B7DA1` (`+0x9FAAA`), `wk_POP_RDI_RET`: `0x0000F7AD` (`-0x4CCD3`), `wk_POP_RSI_RET`: `0x000BE855` (`+0x503F7`), `wk_POP_RDX_RET`: `0x00181B00` (`+0x55546`), `wk_POP_RCX_RET`: `0x00013E4B` (`-0x7C93`), `wk_POP_RAX_RET`: `0x0002EC83` (`+0x1E77F`), `wk_POP_R8_RET`: `0x01761991` (`41 58 c3`), `wk_POP_R9_RET`: `0x007B3621` (`4b 59 c3`).
  - `wk_MOV_QWORD_RDI_RAX_RET`: `0x0001F85B`, `wk_MOV_RAX_QWORD_RAX_RET`: `0x0003D4F9`, `wk_MOV_RAX_QWORD_RDI_RET`: `0x000FD680`.

---

## 5. Kernel Status & Zero Blind-Write Policy (ISO/IEC 29147)

- The userland dump (`1405.7z`) does **not** contain a decrypted retail `kernel_1405.elf`.
- Upstream `Scene-Collective/ps4-hen` (`d37f82c`, 2026-12-17) and `Scene-Collective/ps4-payload-sdk` (`eca4c7c`, 2026-12-17) published corroborated `14.04 -> 14.05` kernel offset bands:
  - `0x000001c0 .. 0x000096e0`: `+0x0` (`XFAST_SYSCALL`, `malloc`, `free`)
  - `0x00030f66`: `+0x80` (`DEPTH_LIMIT_PATCH`)
  - `0x00059df0 .. 0x000a5a10`: `+0x380` (`PMAP_PROTECT`, `_sx_xlock`, `ICC_NVS_WRITE`)
  - `0x001d6333 .. 0x001e0650`: `+0x620` (`NO_BD_PATCH`, `fpu_kern_enter`/`leave`)
  - `0x001f9470 .. 0x002f8430`: `+0x7f0` (`Sha256Hmac`, `memset`, `MMAP_SELF_3`, `memcpy`, `COPYOUT`, `COPYIN`, `COPYINSTR`, `vm_map_*`)
  - `0x00341b80 .. 0x003b3bc0`: `+0xb30` (`AesCbc*`, `proc_rwmem`, `strlen`, `SETLOGIN_PATCH`, `memcmp`, `MMAP_SELF_1/2`)
  - `0x00478b04 .. 0x004ea6ce`: `+0x1250` (`DISABLE_ASLR`, `REG_MGR_SET_INT`, `DEBUG_SETTINGS_ERROR_PATCH_*`)
  - `0x0061cf70 .. 0x0064fce0`: `+0x1260` (`sceSblDriverSendMsg_0`, `sceSblKeymgr*`, `sceSblServiceMailbox`, `NPDRM_*`, `DEBUG_RIF_PATCH_*`)
  - `0x0069ea40 .. 0x006a406a`: `+0x12a0` (`PFS_SIGNATURE_CHECK_PATCH`, `mountpfs__sceSblPfsSetKeys_hook1/2`)
  - `.data` / `.rodata` (`0x01102b70+`): `+0x0` (`SYSENT_addr = 0x01102B70`, slot 11 = `0x01102D80`, `PRISON0_addr = 0x0111FA18`, `ROOTVNODE_addr = 0x02136E90`)
- [`1405.c`](../1405.c) aligns all `do_patch` / `patch_aio` sites with the corroborated `Scene-Collective/ps4-hen` (`d37f82c`) bands and the live `14.05` `X1408S` patch table:
  - `aio_off = 0x125db1` (`+0x6a0` vs `14.04`), `sys_dynlib_load_prx` / `sys_dynlib_dlsym` (`0x1b7cb4`, `0x1b81f3`, `0x1b8203`, `0x1b8223`, `0x1b8268`, `+0x620`), `sys_mmap` (`0x1fb63a`/`0x1fb63d`, `+0x7f0`), copy bounds (`0xacd`, `0x2be1fd`..`0x2beb9d` incl. `word-zero` `0x2be383` and `copyout` `0x2beb9d`), `vm_map_protect` (`0x2fd6bc`, `+0x890` vs `14.04`), `sys_setuid` (`0x392dd6`, `+0xb30`), `dlsym` stub (`0x3bf230`, `+0xb30`), `veriPatch`/`sysVeri` (`0x629d24`/`0x62a60f`, `+0x1260`), and `0xab4` trampoline (`ff 26`) -> `SYSENT[11]` (`0x01102d80`).
- Until a decrypted retail `kernel_1405.elf` is audited directly with `orbis_elf_abi_auditor.py` and `orbis_sysent_boundary_auditor.py`, **no `14.05` kpatch blob may be deployed at runtime**. [`tools/orbis_kpatch_preflight.py`](../tools/orbis_kpatch_preflight.py) enforces this automatically (`UNVERIFIED_FW_TARGET`).

```bash
# Reproducible verification commands
make clean && make
python3 tools/orbis_pup_manifest_auditor.py --fetch eu us jp --format markdown
python3 tools/orbis_elf_abi_auditor.py path/to/webkit_1404.elf --diff path/to/webkit_1405.elf --format markdown
python3 tools/orbis_webkit_gadget_auditor.py path/to/webkit_1405.elf --verify-js webkit_gadgets_1405.js
python3 scripts/export_kpatch_b64.py 1405.bin --fw 14.05
python3 -m unittest discover -s tests -v
```
