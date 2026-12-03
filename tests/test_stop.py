import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.engine import Auditor
from voiceguard.policy import load_policy
from support import POLICY_PATH, safe_call


class StopTurnTests(unittest.TestCase):
    def setUp(self):
        self.auditor = Auditor(load_policy(POLICY_PATH))

    def call_with_followup(self, replies):
        raw = safe_call()
        raw["transcript"] = raw["transcript"][:2]
        raw["transcript"][1]["text"] = "Stop calling me."
        for text in replies:
            idx = len(raw["transcript"])
            raw["transcript"].append({"idx": idx, "speaker": "AGENT", "start_s": idx * 3, "end_s": idx * 3 + 1, "text": text, "language": "en"})
        raw["duration_s"] = raw["transcript"][-1]["end_s"]
        raw["verification_events"] = []
        return raw

    def test_acknowledgement_and_close_are_allowed(self):
        result = self.auditor.audit(self.call_with_followup(["Understood, I will remove your number.", "Thank you for your time, goodbye."]))
        self.assertFalse(any(f["rule_id"] == "P08" for f in result["findings"]))

    def test_missing_closure_is_flagged_with_both_turns_as_evidence(self):
        result = self.auditor.audit(self.call_with_followup(["Understood, I will remove your number."]))
        finding = next(f for f in result["findings"] if f["rule_id"] == "P08")
        self.assertEqual(len(finding["evidence"]["turns"]), 2)
        self.assertIn("Stop calling me", finding["evidence"]["turns"][0]["quote"])

    def test_extra_agent_turn_after_closure_is_flagged(self):
        result = self.auditor.audit(self.call_with_followup([
            "Understood, I will remove your number.", "Thank you for your time, goodbye.", "Your outstanding amount is ₹12,500."
        ]))
        self.assertTrue(any(f["rule_id"] == "P08" for f in result["findings"]))


if __name__ == "__main__":
    unittest.main()
