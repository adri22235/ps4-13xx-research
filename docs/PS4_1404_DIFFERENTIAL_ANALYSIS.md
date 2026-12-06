# PS4 Firmware 14.04 Differential Kernel & Userland Compatibility Analysis

**Research Lab:** García Casado Security Research (`@adri22235`)  
**Standards:** ISO/IEC 29147 (Coordinated Vulnerability Disclosure) & ISO/IEC 30111 (Vulnerability Handling & RCA)  
**Targets:** Orbis OS FW 14.02 (Baseline) vs. FW 14.04  

---

## 1. Corroborated Kernel `.text` / `.data` Shift Bands (`14.02 -> 14.04`)

Cross-referencing `Scene-Collective/ps4-hen` (`403ab04`, PR #81) and `Scene-Collective/ps4-payload-sdk` (`3b20550`):

| Virtual Offset Range (14.02) | Observed Delta (`14.02 -> 14.04`) | Anchor Symbols |
| :--- | :--- | :--- |
| `0x000001c0 .. 0x000a5a10` | `+0x0` | `XFAST_SYSCALL_addr`, `PMAP_PROTECT`, `_sx_xlock_addr`, `ICC_NVS_WRITE` |
| `0x001d63c3 .. 0x004ea75e` | `-0x90` | `NO_BD_PATCH`, `memcpy_addr`, `COPYOUT`, `COPYIN_PATCH_1`, `COPYINSTR_PATCH_1`, `DISABLE_ASLR`, `REG_MGR_SET_INT` |
| `0x0061cfb0 .. 0x006a40aa` | `-0x40` | `sceSblDriverSendMsg_0_addr`, `sceSblKeymgr*`, `sceSblServiceMailbox_addr`, `PFS_SIGNATURE_CHECK_PATCH` |
| `.data` / `.rodata` (`0x01102b70+`) | `+0x0` | `SYSENT_addr` (`0x01102B70`), `PRISON0_addr` (`0x0111FA18`), `ROOTVNODE_addr` (`0x02136E90`) |

---

## 2. Structural Comparison with `ufm42/wobkot` (`src/ps4/impl.js`)

Static inspection of `ufm42/wobkot` (`448dd37`) shows:

1. **Binary parity on FW 14.02:** Decoding `impl_map[14][2].k_shellcode` from Base64 yields **314 bytes** matching [`1402.bin`](../1402.bin) with **0 byte differences**.
2. **Hierarchical fallback (`major -> minor`):** In `wobkot`, `impl_map[14][4]` inherits `libSceNKWebKit.sprx` gadget getters, `lk__error`, and `afterglow` primitives from `14.02 -> 14.00 -> 13.00`, requiring only firmware-specific kernel overrides when userland modules are unchanged:
   - `k_kl_lock`: `0xe6c30` on `14.02` (`14.04` candidate: `0xe6c30` if before the `-0x90` boundary, or `0xe6ba0` if inside the `-0x90` band — must be verified against a decrypted 14.04 kernel ELF).
   - `k_jmp_qword_ptr_rsi`: `0xcf3f44` (`wobkot` 14.02) or `0x7ca2db` (`kpatches` 14.02); differential `-0x40` candidate `0x7ca29b` (must be verified against a decrypted 14.04 kernel ELF).
   - `k_shellcode`: Generated directly from [`1404.c`](../1404.c) -> [`1404.bin`](../1404.bin) (314 bytes) via [`scripts/export_kpatch_b64.py`](../scripts/export_kpatch_b64.py).
3. **Userland Module Check (14.04):** Sony's 14.04 update specifically targeted security mitigations. Any `14.04` userland integration must first verify whether `libSceNKWebKit.sprx` and `libkernel` kept identical `.text` offsets or require updated gadget addresses (see [`webkit_gadgets_1404.js`](../webkit_gadgets_1404.js)).

---

## 3. Reproducible Export

```bash
make clean && make
python3 scripts/export_kpatch_b64.py 1404.bin --fw 14.04
```
