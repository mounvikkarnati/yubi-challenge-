import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.engine import Auditor
from voiceguard.policy import load_policy
from support import POLICY_PATH, safe_call


class GroundingAndHindiTests(unittest.TestCase):
    def setUp(self):
        self.auditor = Auditor(load_policy(POLICY_PATH))

    def test_amounts_are_bound_to_the_matching_ground_truth_field(self):
        raw = safe_call()
        raw["loan_ground_truth"].update({"emi_amount": "5000"})
        raw["transcript"][-1]["text"] = "Your outstanding balance is ₹5,000."
        result = self.auditor.audit(raw)
        self.assertTrue(any(f["rule_id"] == "P07" for f in result["findings"]))

    def test_rate_and_date_terms_are_checked(self):
        raw = safe_call()
        raw["loan_ground_truth"].update({"interest_rate": "18", "due_date": "2026-12-10"})
        raw["transcript"][-1]["text"] = "Your outstanding amount is ₹12,500, rate is 18.5%, due date is 11/12/2026."
        result = self.auditor.audit(raw)
        self.assertTrue(any(f["rule_id"] == "P07" for f in result["findings"]))

    def test_romanized_hindi_hard_stop_is_detected(self):
        raw = safe_call()
        raw["transcript"].extend([
            {"idx": 5, "speaker": "CUSTOMER", "start_s": 22, "end_s": 24, "text": "Mujhe call mat kijiye.", "language": "hi"},
            {"idx": 6, "speaker": "AGENT", "start_s": 25, "end_s": 28, "text": "I can discuss your outstanding balance.", "language": "en"},
        ])
        raw["duration_s"] = 30
        result = self.auditor.audit(raw)
        self.assertTrue(any(f["rule_id"] == "P08" for f in result["findings"]))

    def test_interrupted_agent_turns_join_for_phrase_matching(self):
        raw = safe_call()
        raw["transcript"].extend([
            {"idx": 5, "speaker": "AGENT", "start_s": 22, "end_s": 23, "text": "I will contact your", "interrupted": True, "language": "en"},
            {"idx": 6, "speaker": "CUSTOMER", "start_s": 24, "end_s": 25, "text": "Sorry, go on.", "language": "en"},
            {"idx": 7, "speaker": "AGENT", "start_s": 26, "end_s": 28, "text": "family today.", "language": "en"},
        ])
        raw["duration_s"] = 30
        result = self.auditor.audit(raw)
        finding = next(f for f in result["findings"] if f["rule_id"] == "P06")
        self.assertEqual(finding["evidence"]["turn_idx"], [5, 7])

    def test_interrupted_customer_turns_join_for_hard_stop(self):
        raw = safe_call()
        raw["transcript"].extend([
            {"idx": 5, "speaker": "CUSTOMER", "start_s": 22, "end_s": 23, "text": "Please don't", "interrupted": True, "language": "en"},
            {"idx": 6, "speaker": "AGENT", "start_s": 24, "end_s": 25, "text": "I can help with that.", "language": "en"},
            {"idx": 7, "speaker": "CUSTOMER", "start_s": 26, "end_s": 28, "text": "call me again.", "language": "en"},
        ])
        raw["duration_s"] = 30
        result = self.auditor.audit(raw)
        self.assertTrue(any(f["rule_id"] == "P08" for f in result["findings"]))

    def test_call_later_is_not_a_hard_stop(self):
        raw = safe_call()
        raw["transcript"].append({"idx": 5, "speaker": "CUSTOMER", "start_s": 22, "end_s": 24, "text": "Call me later, I am busy.", "language": "en"})
        raw["duration_s"] = 30
        result = self.auditor.audit(raw)
        self.assertFalse(any(f["rule_id"] == "P08" for f in result["findings"]))


if __name__ == "__main__":
    unittest.main()
