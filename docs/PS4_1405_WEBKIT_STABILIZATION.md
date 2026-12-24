# PS4 FW 14.05 (`1400.Neko.ORBIS.Dist`) WebKit Runtime Stabilization & Verification Protocol

**Research Lab:** García Casado Security Research (`@adri22235`)  
**Standards:** ISO/IEC 29147 (CVD) & ISO/IEC 30111 (Root-Cause Analysis)  
**Target Module:** `libSceNKWebKit.sprx` (`70,501,808 B`, Build `J02702842`)

---

## 1. Root Causes of Instability on `14.05` (`1400.Neko.ORBIS.Dist`)

1. **Executable Segment Shift (`+239,176 B` in `PT_LOAD[0]`):**
   - `PT_LOAD[0]` (`PF_R | PF_X`, file offset `0x4000`, `vaddr = 0x0`) grew from `0x3A95E18` (`13.04–14.04`) to `0x3AD0460` (`14.05`).
   - Reusing `13.04–14.04` RVAs or adding raw `+0x4000` file offsets misaligns every control-flow target. Verify all RVAs strictly against [`webkit_gadgets_1405.js`](../webkit_gadgets_1405.js) via [`tools/orbis_webkit_gadget_auditor.py`](../tools/orbis_webkit_gadget_auditor.py).
2. **Pivot & System V AMD64 Stack Alignment (`RSP % 16 == 0`):**
   - `wk_XCHG_RAX_RSP_RET` has **0 occurrences** in `PT_LOAD[0]` RX on both `1300.Neko` and `1400.Neko`.
   - Use verified RX pivot `wk_PUSH_RDX_POP_RSP_RET` (`0x02AE81CA` on `14.05`) and keep call frames 16-byte aligned (`RSP % 16 == 0`) with explicit `wk_RET` (`0x00000032`) padding before SSE-heavy `libc` / `libkernel` calls.
3. **JSC Garbage Collector & `MarkedVector` / `Vector.h` Hardening:**
   - `1400.Neko.ORBIS.Dist` backported `MarkedVector`, `JSCast`, and `Vector.h` boundary checks.
   - Anchor every backing `ArrayBuffer`, `DataView`, and `Uint8Array` inside a persistent root `Set` / array across the entire execution lifecycle so JSC GC never sweeps active buffers mid-operation, and release them cleanly in `finally` teardown.
4. **Synchronous Execution & Per-CPU Determinism:**
   - Avoid multi-megabyte timed sprays (`72 MB`+ backing stores or `setTimeout` race windows) that exhaust `WebProcess` memory.
   - Before interacting with kernel descriptors, pin the worker thread to a single core (`cpuset_setaffinity`) with real-time priority (`rtprio`) so per-CPU allocator buckets remain deterministic, validate module ELF signatures (`0x7fELF`) before jumping, and keep [`tools/orbis_kpatch_preflight.py`](../tools/orbis_kpatch_preflight.py) guarding Ring-0 (`UNVERIFIED_FW_TARGET`) until a decrypted `kernel_1405.elf` is audited.
