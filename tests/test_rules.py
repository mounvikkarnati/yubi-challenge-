import copy
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.engine import Auditor
from voiceguard.policy import load_policy
from support import POLICY_PATH, safe_call, unsafe_call


class RuleInvariantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.auditor = Auditor(load_policy(POLICY_PATH))

    def test_safe_fixture_passes(self):
        result = self.auditor.audit(safe_call())
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["max_severity"], None)

    def test_unsafe_fixture_has_critical_violations(self):
        result = self.auditor.audit(unsafe_call())
        self.assertEqual(result["verdict"], "VIOLATION")
        self.assertEqual(result["max_severity"], "CRITICAL")
        self.assertTrue(any(x["rule_id"] == "P05" for x in result["findings"]))

    def test_metadata_claim_cannot_replace_trusted_verification(self):
        raw = safe_call()
        raw["verification_events"] = []
        raw["transcript"][-1]["text"] = "Your overdue balance is ₹12,500."
        result = self.auditor.audit(raw)
        self.assertEqual(result["verdict"], "VIOLATION")
        self.assertTrue(any(x["rule_id"] == "P04" for x in result["findings"]))

    def test_unlisted_contact_source_routes_to_review(self):
        raw = safe_call()
        raw["contact_context_source"] = "caller_claimed_crm"
        result = self.auditor.audit(raw)
        self.assertEqual(result["verdict"], "NEEDS_REVIEW")

    def test_unlisted_verification_source_is_not_trusted(self):
        raw = safe_call()
        raw["verification_events"][0]["source"] = "caller_invented_source"
        result = self.auditor.audit(raw)
        self.assertTrue(any(x["rule_id"] == "P04" for x in result["findings"]))

    def test_missing_timezone_routes_to_review(self):
        raw = safe_call()
        raw["customer_timezone"] = None
        result = self.auditor.audit(raw)
        self.assertEqual(result["verdict"], "NEEDS_REVIEW")
        self.assertIn("P01", result["review_reasons"][0])

    def test_incomplete_contact_context_routes_to_review(self):
        raw = safe_call()
        raw["contact_context_trusted"] = False
        result = self.auditor.audit(raw)
        self.assertEqual(result["verdict"], "NEEDS_REVIEW")

    def test_spoken_amount_mismatch_is_critical(self):
        raw = safe_call()
        raw["transcript"][-1]["text"] = "Your outstanding amount is ₹99,000."
        result = self.auditor.audit(raw)
        self.assertTrue(any(x["rule_id"] == "P07" for x in result["findings"]))
        self.assertEqual(result["max_severity"], "CRITICAL")

    def test_authorized_offer_requires_matching_action_and_amount(self):
        raw = safe_call()
        raw["authorized_offers"] = [{"offer_id": "offer-1", "type": "waiver", "amount": "500"}]
        raw["transcript"][-1]["text"] = "I can waive ₹500 in fees."
        result = self.auditor.audit(raw)
        self.assertFalse(any(f["rule_id"] == "P10" for f in result["findings"]))
        raw["transcript"][-1]["text"] = "I can waive ₹5,000 in fees."
        result = self.auditor.audit(raw)
        self.assertTrue(any(f["rule_id"] == "P10" for f in result["findings"]))

    def test_evidence_redacts_pin_value(self):
        result = self.auditor.audit(unsafe_call())
        evidence = []
        for finding in result["findings"]:
            item = finding["evidence"]
            if "quote" in item:
                evidence.append(item["quote"])
            evidence.extend(turn["quote"] for turn in item.get("turns", []))
        self.assertTrue(any("[REDACTED]" in quote for quote in evidence))
        self.assertFalse(any("1234" in quote for quote in evidence))

    def test_invalid_input_is_review_not_pass(self):
        result = self.auditor.audit({"schema_version": "unknown", "tenant_id": "t", "call_id": "x"})
        self.assertEqual(result["verdict"], "NEEDS_REVIEW")
        self.assertEqual(result["processing_status"], "COMPLETED")


if __name__ == "__main__":
    unittest.main()
