import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.engine import Auditor
from voiceguard.policy import load_policy
from support import POLICY_PATH, safe_call


class CallingWindowBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.auditor = Auditor(load_policy(POLICY_PATH))

    def verdict_at(self, utc_time):
        raw = safe_call()
        raw["call_start_utc"] = utc_time
        return self.auditor.audit(raw)

    def test_start_boundary_is_inclusive(self):
        # 02:30 UTC is 08:00 in Asia/Kolkata.
        result = self.verdict_at("2026-12-01T02:30:00+00:00")
        self.assertFalse(any(f["rule_id"] == "P01" for f in result["findings"]))

    def test_end_boundary_is_exclusive(self):
        # 13:30 UTC is 19:00 in Asia/Kolkata.
        result = self.verdict_at("2026-12-01T13:30:00+00:00")
        self.assertTrue(any(f["rule_id"] == "P01" for f in result["findings"]))

    def test_dst_conversion_uses_iana_timezone(self):
        raw = safe_call()
        raw["customer_timezone"] = "Europe/London"
        raw["call_start_utc"] = "2026-07-01T07:00:00+00:00"  # BST 08:00
        result = self.auditor.audit(raw)
        self.assertFalse(any(f["rule_id"] == "P01" for f in result["findings"]))


if __name__ == "__main__":
    unittest.main()
