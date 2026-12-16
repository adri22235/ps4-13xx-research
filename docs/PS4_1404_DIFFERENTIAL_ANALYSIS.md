# PS4 Firmware 14.04 Differential Kernel & Userland Compatibility Analysis

**Research Lab:** García Casado Security Research (`@adri22235`)  
**Standards:** ISO/IEC 29147 (Coordinated Vulnerability Disclosure) & ISO/IEC 30111 (Vulnerability Handling & RCA)  
**Targets:** Orbis OS FW 14.02 (Baseline) vs. FW 14.04 (`J02702003 / r231040`)  

---

## 1. Corroborated Kernel `.text` / `.data` Shift Bands (`14.02 -> 14.04`)

Cross-referencing `Scene-Collective/ps4-hen` (`403ab04`, PR #81), `Scene-Collective/ps4-payload-sdk` (`3b20550`), and the retail `kernel_1404.elf` (`20,080,272` B, SHA-256 `b715b501..9c78`) audit in `saudid0s/1404hen` (`fw14_patch_kexec_1404.js` & `patches/1404patch.bin`, 278 B):

| Virtual Offset Range (14.04) | Delta vs `14.02` | Verified Anchor Symbols |
| :--- | :--- | :--- |
| `0x000001c0 .. 0x000a5a10` | `+0x0` | `XFAST_SYSCALL_addr`, `amd64_syscall` (`0x490..0x4c2`), `bcopy` (`0xacd`), `PMAP_PROTECT`, `_sx_xlock_addr`, `ICC_NVS_WRITE` |
| `0x00170a56` | `-0x90` | Native `jmp qword ptr [rsi]` (`ff 26`) kexec gadget in `kernel_1404.elf` |
| `0x001b7694 .. 0x003be700` | `-0x90` | `sys_dynlib_load_prx` (`0x1b7694`), `sys_dynlib_dlsym` (`0x1b7bd3`, `0x1b7be3`, `0x1b7c03`, `0x1b7c48`), `sys_mmap` (`0x1fae4a`/`0x1fae4d`), `NO_BD_PATCH`, `memcpy`, `copyin`, `copyinstr`, `copystr`, `vm_map_protect` (`0x2fce2c`), `sys_setuid` (`0x3922a6`), `dlsym` stub (`0x3be700`) |
| `0x00427df0` | Optional guard | `1404hen` DMEM teardown bypass (`0f8e -> 90e9`) preventing `failed to free DMEM: 2` on blockpool close |
| `0x0061cf70 .. 0x006a406a` | `-0x40` | `sceSblDriverSendMsg_0_addr`, `veriPatch` (`0x628ac4`), `sysVeri` (`0x6293af`), `sceSblServiceMailbox_addr`, `PFS_SIGNATURE_CHECK_PATCH` |
| `.data` / `.rodata` (`0x01102b70+`) | `+0x0` | `SYSENT_addr` (`0x01102B70`, slot 11 = `0x01102D80`), `PRISON0_addr` (`0x0111FA18`), `ROOTVNODE_addr` (`0x02136E90`) |

---

## 2. Userland Module Parity (`14.00 / 14.02` vs `14.04`)

Measurements recorded in `saudid0s/1404hen` (`ps4_offsets.js`) and `idntusemodz/14.04-Webkit-Testing`:

1. **`libSceNKWebKit.sprx` (70,255,992 B decrypted):** Byte-identical across `13.50`, `14.00`, `14.02`, and `14.04` (SHA-256 `48fa2ace61dfb4598f171fe9420a0b0f5ad965e124921819929838fc84ea16bb`), confirming WebKit gadget RVAs remain valid across those builds.
2. **`libkernel_web.sprx` (448,824 B decrypted):** Differs by 84 bytes between `14.00` and `14.04` (60 build-id ASCII bytes + 1 version immediate at `0x33c10` + 23 non-`PT_LOAD`/RW bytes); key stubs (`k_pthread_create = 0x214d0`, `k__error = 0x25e70`, 35/35 syscall stubs) keep identical RVAs.
3. **`1404hen` vs [`1404.c`](../1404.c):** Every kernel RVA in [`1404.c`](../1404.c) (`do_patch`) now matches the 26 verified writes of `fw14_patch_kexec_1404.js` / `patches/1404patch.bin` (278 B) including native `KEXEC_GADGET = 0x170a56`.

---

## 3. Reproducible Build & Preflight Verification

```bash
make clean && make
python3 tools/orbis_kpatch_preflight.py 1404.c --fw 14.04 --bin 1404.bin
python3 scripts/export_kpatch_b64.py 1404.bin --fw 14.04
python3 -m unittest discover -s tests -v
```
