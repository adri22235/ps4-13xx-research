# PS4 Firmware 14.05 Official Telemetry & Differential Security Analysis (`14.04 -> 14.05`)

**Research Lab:** García Casado Security Research (`@adri22235`)  
**Standards:** ISO/IEC 29147 (Coordinated Vulnerability Disclosure) & ISO/IEC 30111 (Vulnerability Handling & RCA)  
**Targets:** Orbis OS FW 14.04 (Corroborated Baseline) vs. FW 14.05 (`14.050.000` / SDK `14.050.001`)

---

## 1. Official Sony Release Telemetry (EU / US / JP Cross-Verified)

Queried directly from official Sony `ps4-updatelist.xml` endpoints (`feu01`, `fus01`, `fjp01`) on **2026-12-18** using [`tools/orbis_pup_manifest_auditor.py`](../tools/orbis_pup_manifest_auditor.py):

| Field | Value (EU / US / JP — 100% Global Parity) |
| :--- | :--- |
| **Public Release Date** | **2026-12-15** (shipped alongside PS5 `26.08-14.42.00`) |
| **Sony CDN Build Stamp** | `2026_1208` (**2026-12-08**, 7 days prior to public rollout) |
| **Label / Version / SDK** | `14.05` / `14.050.000` / `14.050.001` |
| **Force Update Floor (`level0` / `level1`)** | `13.520.000` |
| **System PUP Size / MD5** | `504,153,600` bytes (`480.80 MiB`) / `9a72eb684eeaa2950c3c15b189e616eb` |
| **Recovery PUP Size / MD5** | `1,084,461,056` bytes (`1,034.22 MiB`) / `e6e51534cbb6ddf22a9a945ffef457a0` |
| **Official Changelog** | *"We've made some security fixes to the system software."* (zero user-facing features) |

---

## 2. Security & Patch Posture (`14.04 -> 14.05`)

1. **Targeted Security Hardening:** FW 14.05 is a pure maintenance and security patch closing recent userland/WebKit and kernel attack surfaces disclosed against FW `<= 14.04`.
2. **Cross-Region Uniformity:** EU, US, and JP manifests advertise byte-identical System and Recovery PUP MD5 hashes and sizes (`CONSISTENT`), meaning any verified differential findings on decrypted modules apply uniformly across retail regions.
3. **Zero Blind-Write Policy (ISO/IEC 29147):** Until decrypted retail `kernel_1405.elf`, `libSceNKWebKit.sprx`, and `libkernel_web.sprx` dumps are audited directly, **no 14.04 kernel RVAs or kpatch blobs may be reused on 14.05**. [`tools/orbis_kpatch_preflight.py`](../tools/orbis_kpatch_preflight.py) now explicitly fails pre-flight (`UNVERIFIED_FW_TARGET`) whenever `--fw 14.05` is supplied without corroborated dump verification.

---

## 3. Reproducible Differential Audit Workflow (Once Decrypted 14.05 Modules Are Available)

Run the repository's zero-dependency auditors to measure exact module drift and kernel ABI deltas between `14.04` and `14.05`:

```bash
# 1. Verify live EU/US/JP Sony PUP manifest parity + hash decrypted 14.05 modules
#    against the corroborated 13.50-14.04 WebKit baseline (48fa2ace...16bb)
python3 tools/orbis_pup_manifest_auditor.py \
  --fetch eu us jp \
  --module-dir /path/to/decrypted_1405_modules \
  --format markdown

# 2. Diff ELF64 mitigations & exported symbols (libSceNKWebKit.sprx / libkernel_web.sprx / kernel.elf)
python3 tools/orbis_elf_abi_auditor.py /path/to/module_1404.elf \
  --diff /path/to/module_1405.elf \
  --format markdown

# 3. Diff 48-byte LP64 sysent table, handler RVAs, and Capsicum flags
python3 tools/orbis_sysent_boundary_auditor.py /path/to/kernel_1404.elf \
  --diff /path/to/kernel_1405.elf \
  --format markdown

# 4. Run full automated regression test suite
python3 -m unittest discover -s tests -v
```

### Priority Differential Checkpoints (`14.04` Baseline Anchors)
- **`libSceNKWebKit.sprx`:** Verify whether SHA-256 diverges from `48fa2ace61dfb4598f171fe9420a0b0f5ad965e124921819929838fc84ea16bb` (byte-identical across `13.50`, `14.00`, `14.02`, and `14.04`). Any divergence confirms a WebKit security rebuild and invalidates prior gadget RVAs.
- **`libkernel_web.sprx`:** Check `k_pthread_create` (`0x214d0`), `k__error` (`0x25e70`), and the 35 syscall stubs for size or RVA shifts.
- **`kernel.elf`:** Measure `.text` shift bands relative to `14.04` (`0x000001c0..0x000a5a10`, `0x001b7694..0x003be700`, `0x0061cf70..0x006a406a`) and verify whether `.data` anchors (`SYSENT_addr = 0x01102B70`, `PRISON0_addr = 0x0111FA18`, `ROOTVNODE_addr = 0x02136E90`) remain invariant.
