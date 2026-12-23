/* Copyright (C) 2024-2026 anonymous

This file is part of PSFree.

PSFree is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

PSFree is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.  */

// 14.05 — Orbis OS Kernel Mitigation & Patch Surface Differential Baseline
// Research Lab: García Casado Security Research | Adrián García Casado (@adri22235)
// Standard: ISO/IEC 29147 (CVD) & ISO/IEC 30111 (Vulnerability Handling & RCA)
// Corroborated 14.04 -> 14.05 Kernel Shift Bands via Scene-Collective/ps4-hen (d37f82c)
// and Scene-Collective/ps4-payload-sdk (eca4c7c):
//   - [0x000001c0..0x000096e0] : +0x0    (XFAST_SYSCALL=0x1c0, malloc/free, amd64_syscall, bcopy)
//   - [0x00030f66]             : +0x80   (DEPTH_LIMIT_PATCH)
//   - [0x00059df0..0x000a5a10] : +0x380  (PMAP_PROTECT, _sx_xlock, ICC_NVS_WRITE)
//   - [0x001d6333..0x001e0650] : +0x620  (NO_BD_PATCH, fpu_kern_enter/leave)
//   - [0x001f9470..0x002f8430] : +0x7f0  (Sha256Hmac, memset, sys_mmap, memcpy, copyin/instr, vm_map)
//   - [0x00341b80..0x003b3bc0] : +0xb30  (AesCbc, proc_rwmem, strlen, memcmp, sys_setuid, MMAP_SELF_1/2)
//   - [0x0061cf70..0x0064e2de] : +0x1260 (SBL/authmgr/npdrm, veriPatch, sysVeri)
//   - [.data / .rodata]        : +0x0    (SYSENT_addr=0x01102B70, PRISON0=0x0111FA18, ROOTVNODE=0x02136E90)
// Note: Sites inside unbridged sub-bands (aio_off, KEXEC_GADGET 0x170a56, sys_dynlib_*
// 0x1b7694..0x1b7c48, and dlsym stub 0x3be700) carry +0x620 / +0xb30 differential
// predictions and MUST be byte-checked against a decrypted 14.05 kernel ELF before use.

#include "types.h"
#include "utils.h"

static inline void patch_aio(void *kbase);
static inline void do_patch(void *kbase);

__attribute__((section (".text.start")))
int kpatch(void *td) {
    const u64 xfast_syscall_off = 0x1c0; // Corroborated +0x0 (K1405_XFAST_SYSCALL)
    void * const kbase = (void *)rdmsr(0xc0000082) - xfast_syscall_off;

    do_patch(kbase);
#ifdef AIO_PATCH
    patch_aio(kbase);
#endif

    return 0;
}

#ifdef AIO_PATCH
__attribute__((always_inline))
static inline void patch_aio(void *kbase) {
    disable_cr0_wp();

    const u64 aio_off = 0x125d31; // Differential 14.04 (0x125711) + 0x620 (pending 14.05 ELF check)

    // patch = {0xeb, 0x48}
    write16(kbase, aio_off, 0x48eb);

    // offset = 0x42
    // patch = {0xeb, 0x06}
    write16(kbase, aio_off + 0x42, 0x06eb);

    // offset = 0x4a
    // patch = {0x41, 0x83, 0xbf, 0xa0, 0x04, 0x00, 0x00, 0x00}
    write64(kbase, aio_off + 0x4a, 0x00000004a0bf8341);

    // offset = 0x58
    // patch = {0x49, 0x8b, 0x87, 0xd0, 0x04, 0x00, 0x00}
    write32(kbase, aio_off + 0x58, 0xd0878b49);
    write16(kbase, aio_off + 0x5c, 0x0004);
    write8(kbase, aio_off + 0x5e, 0x00);

    // offset = 0x65
    // patch = {0x49, 0x8b, 0xb7, 0xb0, 0x04, 0x00, 0x00}
    write32(kbase, aio_off + 0x65, 0xb0b78b49);
    write16(kbase, aio_off + 0x69, 0x0004);
    write8(kbase, aio_off + 0x6b, 0x00);

    // offset = 0x7d
    // patch = {0x49, 0x8b, 0x87, 0x40, 0x05, 0x00, 0x00}
    write32(kbase, aio_off + 0x7d, 0x40878b49);
    write16(kbase, aio_off + 0x81, 0x0005);
    write8(kbase, aio_off + 0x83, 0x00);

    // offset = 0x8a
    // patch = {0x49, 0x8b, 0xb7, 0x20, 0x05, 0x00, 0x00}
    write32(kbase, aio_off + 0x8a, 0x20b78b49);
    write16(kbase, aio_off + 0x8e, 0x0005);
    write8(kbase, aio_off + 0x90, 0x00);

    // offset = 0xa2
    // patch = {0x49, 0x8d, 0xbf, 0xc0, 0x00, 0x00, 0x00}
    write32(kbase, aio_off + 0xa2, 0xc0bf8d49);
    write16(kbase, aio_off + 0xa6, 0x0000);
    write8(kbase, aio_off + 0xa8, 0x00);

    // offset = 0xae
    // patch = {0x49, 0x8d, 0xbf, 0xe0, 0x00, 0x00, 0x00}
    write32(kbase, aio_off + 0xae, 0xe0bf8d49);
    write16(kbase, aio_off + 0xb2, 0x0000);
    write8(kbase, aio_off + 0xb4, 0x00);

    // offset = 0xc1
    // patch = {0x49, 0x8d, 0xbf, 0x00, 0x01, 0x00, 0x00}
    write32(kbase, aio_off + 0xc1, 0x00bf8d49);
    write16(kbase, aio_off + 0xc5, 0x0001);
    write8(kbase, aio_off + 0xc7, 0x00);

    // offset = 0xcd
    // patch = {0x49, 0x8d, 0xbf, 0x20, 0x01, 0x00, 0x00}
    write32(kbase, aio_off + 0xcd, 0x20bf8d49);
    write16(kbase, aio_off + 0xd1, 0x0001);
    write8(kbase, aio_off + 0xd3, 0x00);

    // offset = 0xde
    // patch = {0x49, 0x8b, 0xff}
    write16(kbase, aio_off + 0xde, 0x8b49);
    write8(kbase, aio_off + 0xe0, 0xff);

    enable_cr0_wp();
}
#endif

__attribute__((always_inline))
static inline void do_patch(void *kbase) {
    disable_cr0_wp();

    // LightningMods's additional dlsym patches from PPPwn (differential +0x620 vs 14.04; pending 14.05 ELF check)
    write16(kbase, 0x1b81f3, 0x04eb); // skip check 1 (14.04: 0x1b7bd3)
    write16(kbase, 0x1b8203, 0x04eb); // skip check 2 (14.04: 0x1b7be3)
    write16(kbase, 0x1b8223, 0xe990); // nop + jmp    (14.04: 0x1b7c03)

    // ChendoChap's patches from pOOBs4
    write16(kbase, 0x629d24, 0x00eb); // veriPatch  (+0x1260 SBL band; 14.04: 0x628ac4)
    write8(kbase, 0xacd, 0xeb);       // bcopy      (+0x0 low-text band)
    write8(kbase, 0x2be1fd, 0xeb);    // bzero      (+0x7f0 copy/mem band; 14.04: 0x2bda0d)
    write8(kbase, 0x2be241, 0xeb);    // pagezero   (+0x7f0 copy/mem band; 14.04: 0x2bda51)
    write8(kbase, 0x2be2bd, 0xeb);    // memcpy     (+0x7f0 verified memcpy_addr=0x2be2b0)
    write8(kbase, 0x2be301, 0xeb);    // pagecopy   (+0x7f0 copy/mem band; 14.04: 0x2bdb11)
    write8(kbase, 0x2be4ad, 0xeb);    // copyin     (+0x7f0 verified COPYIN_PATCH_1=0x2be4f7)
    write8(kbase, 0x2be95d, 0xeb);    // copyinstr  (+0x7f0 verified COPYINSTR_PATCH_1=0x2be9a3)
    write8(kbase, 0x2bea2d, 0xeb);    // copystr    (+0x7f0 copy/mem band; 14.04: 0x2be23d)

    // stop sysVeri from causing a delayed panic on suspend (+0x1260 SBL band; 14.04: 0x6293af)
    write16(kbase, 0x62a60f, 0x00eb);

    // patch amd64_syscall() to allow calling syscalls everywhere (+0x0 low-text band)
    write32(kbase, 0x490, 0);
    write8(kbase, 0x4c2, 0xeb);
    write16(kbase, 0x4b9, 0x00eb);
    write16(kbase, 0x4b5, 0x00eb);

    // patch sys_setuid() to allow freely changing the effective user ID (+0xb30; 14.04: 0x3922a6)
    write8(kbase, 0x392dd6, 0xeb);

    // patch vm_map_protect() (called by sys_mprotect()) to allow rwx mappings (+0x7f0; 14.04: 0x2fce2c)
    write16(kbase, 0x2fd61c, 0x04eb);

    // patch sys_dynlib_load_prx() (differential +0x620 vs 14.04; pending 14.05 ELF check)
    write16(kbase, 0x1b7cb4, 0xe990);

    // patch sys_dynlib_dlsym() to allow dynamic symbol resolution everywhere (differential +0x620 vs 14.04)
    write16(kbase, 0x1b8268, 0xe990);
    // patched_function: "xor eax, eax; ret" (+0xb30; 14.04: 0x3be700)
    write32(kbase, 0x3bf230, 0xc3c03148);

    // patch sys_mmap() to allow rwx mappings: 0x33 -> 0x37 (+0x7f0; 14.04: 0x1fae4a/0x1fae4d)
    write8(kbase, 0x1fb63a, 0x37);
    write8(kbase, 0x1fb63d, 0x37);

    // overwrite the entry of syscall 11 (unimplemented) in sysent
    // Verified SYSENT_addr = 0x01102B70 (+0x0 in Scene-Collective/ps4-hen d37f82c) -> slot 11 = +0x210
    const u64 sysent_11_off = 0x1102d80;
    // .sy_narg = 2
    write32(kbase, sysent_11_off, 2);
    // .sy_call = kbase + 0x171076 (differential +0x620 vs 14.04 0x170a56; pending 14.05 ELF check)
    write64(kbase, sysent_11_off + 8, kbase + 0x171076);
    // .sy_thrcnt = SY_THR_STATIC
    write32(kbase, sysent_11_off + 0x2c, 1);

    enable_cr0_wp();
}
