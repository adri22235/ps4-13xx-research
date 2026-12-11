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

// 14.04 — Orbis OS Kernel Mitigation & Patch Surface Baseline (WebKit/PSFree kpatch)
// Research Lab: García Casado Security Research | Adrián García Casado (@adri22235)
// Standard: ISO/IEC 29147 (CVD) & ISO/IEC 30111 (Vulnerability Handling & RCA)
// Verified Sources:
//   - Scene-Collective/ps4-hen (403ab04) & ps4-payload-sdk (3b20550)
//   - Dump-verified 14.04 BOOTSTRAP_1404 & PATCH_TABLE["14.04"] (idntusemodz/14.04-Webkit-Testing)
//     confirming sys_mmap (0x1fb2da/0x1fb2dd), sys_dynlib_dlsym (0x1b7c62/0x1b7c70/0x1b7caf),
//     sys_dynlib_load_prx (0x1b7694), word-zero (0x2bdb93), copyout (0x2be3ad),
//     and sysent[11] trampoline (0xab4 -> 0x1102d80).

#include "types.h"
#include "utils.h"

static inline void patch_aio(void *kbase);
static inline void do_patch(void *kbase);

__attribute__((section (".text.start")))
int kpatch(void *td) {
    const u64 xfast_syscall_off = 0x1c0; // Verified +0x0 (K1404_XFAST_SYSCALL)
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

    const u64 aio_off = 0x125711; // Differential 14.02 (0x1257a1) - 0x90 (pending AIO dump check)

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

    // sys_dynlib_dlsym() near-jump patches (verified in 14.04 PATCH_TABLE: 0f85 -> 90e9)
    write16(kbase, 0x1b7c62, 0xe990); // dlsym first check
    write16(kbase, 0x1b7c70, 0xe990); // dlsym second check

    // ChendoChap's patches from pOOBs4 + new 14.04 copy sites
    write16(kbase, 0x628ac4, 0x00eb); // veriPatch  (-0x40 SBL band; verified 7407 -> eb00)
    write8(kbase, 0xacd, 0xeb);       // bcopy      (+0x0 low-text band; verified 76 -> eb)
    write8(kbase, 0x2bda0d, 0xeb);    // bzero      (-0x90 copy/mem band; verified 76 -> eb)
    write8(kbase, 0x2bda51, 0xeb);    // pagezero   (-0x90 copy/mem band; verified 76 -> eb)
    write8(kbase, 0x2bdacd, 0xeb);    // memcpy     (-0x90 copy/mem band; verified 76 -> eb)
    write8(kbase, 0x2bdb11, 0xeb);    // pagecopy   (-0x90 copy/mem band; verified 76 -> eb)
    write8(kbase, 0x2bdb93, 0xeb);    // word-zero  (new in 14.04; verified 76 -> eb)
    write8(kbase, 0x2bdcbd, 0xeb);    // copyin     (-0x90 COPYIN_PATCH_1=0x2bdd07)
    write8(kbase, 0x2be16d, 0xeb);    // copyinstr  (-0x90 COPYINSTR_PATCH_1=0x2be1b3)
    write8(kbase, 0x2be23d, 0xeb);    // copystr    (-0x90 copy/mem band; verified 76 -> eb)
    write8(kbase, 0x2be3ad, 0xeb);    // copyout    (new in 14.04; verified 76 -> eb)

    // stop sysVeri from causing a delayed panic on suspend (verified 7541 -> eb00)
    write16(kbase, 0x6293af, 0x00eb);

    // patch amd64_syscall() to allow calling syscalls everywhere (verified in BOOTSTRAP_1404)
    write32(kbase, 0x490, 0);
    write8(kbase, 0x4c2, 0xeb);
    write16(kbase, 0x4b9, 0x00eb);
    write16(kbase, 0x4b5, 0x00eb);

    // patch sys_setuid() to allow freely changing the effective user ID (-0x90; 14.02: 0x392336)
    write8(kbase, 0x3922a6, 0xeb);

    // patch vm_map_protect() (called by sys_mprotect()) to allow rwx mappings (-0x90; 14.02: 0x2fcebc)
    write16(kbase, 0x2fce2c, 0x04eb);

    // patch sys_dynlib_load_prx() (verified 0f84 -> 90e9)
    write16(kbase, 0x1b7694, 0xe990);

    // patch sys_dynlib_dlsym() to allow dynamic symbol resolution everywhere (verified 0f85 JNE -> 90e90000, 15/15 dump PASS)
    write32(kbase, 0x1b7caf, 0x0000e990);
    // patched_function: "xor eax, eax; ret" (-0x90; 14.02: 0x3be790)
    write32(kbase, 0x3be700, 0xc3c03148);

    // patch sys_mmap() to allow rwx mappings: 0x33 -> 0x37 (verified in BOOTSTRAP_1404)
    write8(kbase, 0x1fb2da, 0x37);
    write8(kbase, 0x1fb2dd, 0x37);

    // overwrite the entry of syscall 11 (unimplemented) in sysent
    // Verified in BOOTSTRAP_1404: 0xab4 trampoline (`jmp qword ptr [rsi]`) -> SYSENT[11] = 0x01102d80
    write16(kbase, 0xab4, 0x26ff);
    const u64 sysent_11_off = 0x1102d80;
    // .sy_narg = 2
    write32(kbase, sysent_11_off, 2);
    // .sy_call = kbase + 0xab4 (`jmp qword ptr [rsi]`)
    write64(kbase, sysent_11_off + 8, kbase + 0xab4);
    // .sy_thrcnt = SY_THR_STATIC
    write32(kbase, sysent_11_off + 0x2c, 1);

    enable_cr0_wp();
}
