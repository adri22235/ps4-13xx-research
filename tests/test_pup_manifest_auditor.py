#!/usr/bin/env python3
"""Unit tests for tools/orbis_pup_manifest_auditor.py."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from tools.orbis_pup_manifest_auditor import (
    KNOWN_MODULE_BASELINES,
    audit_decrypted_modules,
    parse_updatelist_xml,
    verify_cross_region_parity,
)

SAMPLE_EU_1405_XML = """<?xml version="1.0" ?>
<update_data_list>
  <region id="eu">
    <force_update>
      <system level0_system_ex_version="0" level0_system_version="13.520.000" level1_system_ex_version="0" level1_system_version="13.520.000"/>
    </force_update>
    <system_pup ex_version="0" label="14.05" sdk_version="14.050.001" version="14.050.000">
      <update_data update_type="full">
        <image size="504153600">http://deu01.ps4.update.playstation.net/update/ps4/image/2026_1208/sys_9a72eb684eeaa2950c3c15b189e616eb/PS4UPDATE.PUP?dest=eu</image>
      </update_data>
    </system_pup>
    <recovery_pup type="default">
      <system_pup ex_version="0" label="14.05" sdk_version="14.050.001" version="14.050.000"/>
      <image size="1084461056">http://deu01.ps4.update.playstation.net/update/ps4/image/2026_1208/rec_e6e51534cbb6ddf22a9a945ffef457a0/PS4UPDATE.PUP?dest=eu</image>
    </recovery_pup>
  </region>
</update_data_list>
"""

SAMPLE_US_1405_XML = SAMPLE_EU_1405_XML.replace('id="eu"', 'id="us"').replace("deu01", "dus01").replace("dest=eu", "dest=us")


class TestOrbisPupManifestAuditor(unittest.TestCase):
    def test_parse_official_1405_manifest(self) -> None:
        entry = parse_updatelist_xml(SAMPLE_EU_1405_XML)
        self.assertEqual(entry.region, "eu")
        self.assertEqual(entry.label, "14.05")
        self.assertEqual(entry.version, "14.050.000")
        self.assertEqual(entry.sdk_version, "14.050.001")
        self.assertEqual(entry.force_update_level0, "13.520.000")
        self.assertEqual(entry.build_stamp, "2026_1208")
        self.assertEqual(entry.system_pup_size, 504153600)
        self.assertEqual(entry.system_pup_md5, "9a72eb684eeaa2950c3c15b189e616eb")
        self.assertEqual(entry.recovery_pup_size, 1084461056)
        self.assertEqual(entry.recovery_pup_md5, "e6e51534cbb6ddf22a9a945ffef457a0")

    def test_cross_region_parity_consistent_and_mismatch(self) -> None:
        eu = parse_updatelist_xml(SAMPLE_EU_1405_XML)
        us = parse_updatelist_xml(SAMPLE_US_1405_XML)
        ok = verify_cross_region_parity([eu, us])
        self.assertTrue(ok["consistent"])
        self.assertEqual(ok["mismatches"], [])

        tampered = parse_updatelist_xml(
            SAMPLE_US_1405_XML.replace("9a72eb684eeaa2950c3c15b189e616eb", "00000000000000000000000000000000")
        )
        bad = verify_cross_region_parity([eu, tampered])
        self.assertFalse(bad["consistent"])
        self.assertTrue(any("system_pup_md5" in m for m in bad["mismatches"]))

    def test_decrypted_module_drift_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mod_dir = Path(tmp)
            (mod_dir / "libSceNKWebKit.sprx").write_bytes(b"patched-webkit-1405")
            results = {r.filename: r for r in audit_decrypted_modules(mod_dir)}
            self.assertEqual(results["libSceNKWebKit.sprx"].status, "CHANGED")
            self.assertEqual(
                results["libSceNKWebKit.sprx"].sha256,
                hashlib.sha256(b"patched-webkit-1405").hexdigest(),
            )
            self.assertEqual(results["kernel.elf"].status, "MISSING")
            self.assertEqual(
                KNOWN_MODULE_BASELINES["libSceNKWebKit.sprx"]["sha256"],
                "48fa2ace61dfb4598f171fe9420a0b0f5ad965e124921819929838fc84ea16bb",
            )


if __name__ == "__main__":
    unittest.main()
