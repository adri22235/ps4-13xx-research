# PS4 Firmware 14.04 Differential Kernel & Userland Compatibility Analysis

**Research Lab:** García Casado Security Research (`@adri22235`)  
**Standards:** ISO/IEC 29147 (Coordinated Vulnerability Disclosure) & ISO/IEC 30111 (Vulnerability Handling & RCA)  
**Targets:** Orbis OS FW 14.02 (Baseline) vs. FW 14.04  

---

## 1. Corroborated Kernel `.text` / `.data` Shift Bands (`14.02 -> 14.04`)

Cross-referencing `Scene-Collective/ps4-hen` (`403ab04`, PR #81), `Scene-Collective/ps4-payload-sdk` (`3b20550`), and dump-verified `14.04` tables (`BOOTSTRAP_1404` / `PATCH_TABLE["14.04"]` in `idntusemodz/14.04-Webkit-Testing`):

| Virtual Offset Range | Observed 14.04 Site / Delta | Anchor Symbols |
| :--- | :--- | :--- |
| `0x000001c0 .. 0x000a5a10` | `+0x0` | `XFAST_SYSCALL_addr`, `amd64_syscall` (`0x490..0x4c2`), `0xab4`, `bcopy` (`0xacd`), `PMAP_PROTECT`, `_sx_xlock_addr`, `ICC_NVS_WRITE` |
| `0x001b7694 .. 0x001b7caf` | Dump-verified `14.04` (`90e9` JNE/JB) | `sys_dynlib_load_prx` (`0x1b7694`), `sys_dynlib_dlsym` (`0x1b7c62`, `0x1b7c70`, `0x1b7caf`) |
| `0x001fb2da .. 0x001fb2dd` | Dump-verified `14.04` (`0x33 -> 0x37`) | `sys_mmap` RWX max protection bits |
| `0x001d6333 .. 0x004ea6ce` | `-0x90` vs `14.02` + new `14.04` copy sites | `NO_BD_PATCH`, `memcpy`, `word-zero` (`0x2bdb93`), `copyin`, `copyinstr`, `copystr`, `copyout` (`0x2be3ad`), `DISABLE_ASLR`, `REG_MGR_SET_INT` |
| `0x0061cf70 .. 0x006a406a` | `-0x40` vs `14.02` | `sceSblDriverSendMsg_0_addr`, `veriPatch` (`0x628ac4`), `sysVeri` (`0x6293af`), `sceSblServiceMailbox_addr`, `PFS_SIGNATURE_CHECK_PATCH` |
| `.data` / `.rodata` (`0x01102b70+`) | `+0x0` | `SYSENT_addr` (`0x01102B70`), `PRISON0_addr` (`0x0111FA18`), `ROOTVNODE_addr` (`0x02136E90`) |

---

## 2. Structural Comparison with `ufm42/wobkot` & `idntusemodz/14.04-Webkit-Testing`

1. **Binary parity with `ufm42/wobkot` on FW 14.02:** Decoding `impl_map[14][2].k_shellcode` from Base64 yields **314 bytes** matching [`1402.bin`](../1402.bin) with **0 byte differences**.
2. **Audit findings on `idntusemodz/14.04-Webkit-Testing` (`86e70d8`, run14):**
   - `sys_blockpool_open` (`653`) accepts a single `int flags` parameter (`flags & 0xffafffff != 0 -> EINVAL`); pool expansion uses `ioctl(fd, 0xc020a801, &BlockpoolExpandArgs)` (`BPOOLEXPAND`, 32 bytes), not extra open arguments.
   - `sys_blockpool_map` (`654`) signature in Orbis OS is `(void *addr, size_t len, int mem_type, int prot, int flags)` — passing `fd` as arg 0 or arg 4 shifts `len`/`mem_type`/`prot` into invalid values and triggers `EINVAL`.
   - `afterglow-g.js` line 1455 calls `host().p.read8(_ap)` on the JS buffer descriptor object instead of the mapped 64-bit `int64` virtual address.
3. **Full `14.04` kpatch shellcode:** [`1404.c`](../1404.c) now integrates the dump-verified `BOOTSTRAP_1404` and `PATCH_TABLE["14.04"]` sites (`sys_mmap`, `sys_dynlib_dlsym`, `word-zero`, `copyout`, `0xab4` trampoline) alongside `copyin`, `sys_setuid`, and `vm_map_protect`.

---

## 3. Reproducible Export

```bash
make clean && make
python3 scripts/export_kpatch_b64.py 1404.bin --fw 14.04
```
