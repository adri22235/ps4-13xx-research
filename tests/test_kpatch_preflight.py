import tempfile
import unittest
from pathlib import Path

from tools.orbis_kpatch_preflight import (
    audit_hen_offsets,
    audit_kpatch_c_and_bin,
    parse_hen_offsets_c,
    parse_kpatch_writes,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestOrbisKpatchPreflight(unittest.TestCase):
    def test_1404_c_and_bin_pass_preflight(self) -> None:
        report = audit_kpatch_c_and_bin(
            REPO_ROOT / "1404.c",
            "14.04",
            REPO_ROOT / "1404.bin",
        )
        self.assertEqual(report.status, "PASS")
        self.assertGreaterEqual(report.metrics["write_count"], 20)
        self.assertTrue(report.metrics["ends_with_ret"])

    def test_1405_c_and_bin_pass_preflight(self) -> None:
        report = audit_kpatch_c_and_bin(
            REPO_ROOT / "1405.c",
            "14.05",
            REPO_ROOT / "1405.bin",
        )
        codes = {f.code for f in report.findings}
        self.assertEqual(report.status, "FAIL")
        self.assertEqual(codes, {"UNVERIFIED_FW_TARGET"})
        self.assertGreaterEqual(report.metrics["write_count"], 20)
        self.assertTrue(report.metrics["ends_with_ret"])

    def test_hen_offsets_detects_deadc0de_and_sysent_mismatch(self) -> None:
        sample = """
        const struct kpayload_offsets offsets_test = {
          .XFAST_SYSCALL_addr = 0x000001C0,
          .SYSENT_addr = 0x01102340,
          .check_disc_root_param_patch = 0xDEADC0DE,
        };
        """
        entries = parse_hen_offsets_c(sample)
        self.assertEqual(entries["SYSENT_addr"], 0x01102340)
        # 0x01102340 is 13.04 SYSENT_addr, so auditing as 14.04 must fail
        report = audit_hen_offsets(sample, "14.04", "sample.c")
        self.assertEqual(report.status, "FAIL")
        codes = {f.code for f in report.findings}
        self.assertIn("SYSENT_MISMATCH", codes)
        self.assertIn("SENTINEL_DEADC0DE", codes)

    def test_parse_kpatch_writes_resolves_const_addition(self) -> None:
        src = """
        const u64 sysent_11_off = 0x1102d80;
        write32(kbase, sysent_11_off, 2);
        write32(kbase, sysent_11_off + 0x2c, 1);
        """
        writes = parse_kpatch_writes(src)
        self.assertEqual(len(writes), 2)
        self.assertEqual(writes[0]["offset"], 0x01102D80)
        self.assertEqual(writes[1]["offset"], 0x01102DAC)

    def test_bin_without_ret_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_bin = Path(tmp) / "bad.bin"
            bad_bin.write_bytes(b"\x90\x90")
            report = audit_kpatch_c_and_bin(REPO_ROOT / "1404.c", "14.04", bad_bin)
            self.assertEqual(report.status, "FAIL")
            self.assertTrue(any(f.code == "MISSING_RET_EPILOGUE" for f in report.findings))

    def test_unverified_1405_target_fails_preflight(self) -> None:
        report = audit_kpatch_c_and_bin(REPO_ROOT / "1404.c", "14.05", REPO_ROOT / "1404.bin")
        self.assertEqual(report.status, "FAIL")
        self.assertTrue(any(f.code == "UNVERIFIED_FW_TARGET" for f in report.findings))


if __name__ == "__main__":
    unittest.main()
