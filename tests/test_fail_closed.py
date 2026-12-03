import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.engine import Auditor
from voiceguard.policy import load_policy
from support import POLICY_PATH, safe_call


class FailClosedTests(unittest.TestCase):
    def setUp(self):
        self.auditor = Auditor(load_policy(POLICY_PATH))

    def test_low_asr_confidence_cannot_pass(self):
        raw = safe_call()
        raw["transcript"][1]["asr_confidence"] = 0.1
        result = self.auditor.audit(raw)
        self.assertEqual(result["verdict"], "NEEDS_REVIEW")

    def test_dnc_blocks_contact(self):
        raw = safe_call()
        raw["dnc"] = True
        result = self.auditor.audit(raw)
        self.assertEqual(result["verdict"], "VIOLATION")
        self.assertEqual(result["max_severity"], "CRITICAL")

    def test_policy_hash_and_input_hash_are_recorded(self):
        result = self.auditor.audit(safe_call())
        self.assertTrue(result["policy_hash"].startswith("sha256:"))
        self.assertTrue(result["input_hash"].startswith("sha256:"))
        self.assertEqual(result["tiers_run"], ["L1", "L2"])


if __name__ == "__main__":
    unittest.main()
