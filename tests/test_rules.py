import copy
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from engine import Auditor
from policy import load_policy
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

    def test_exact_authorized_offer_is_contiguous_and_negation_is_not_authorization(self):
        raw = safe_call()
        raw["authorized_offers"] = [{"phrase": "waive 50% fee"}]
        raw["transcript"][-1]["text"] = "I can waive 50% fee today."
        self.assertFalse(any(f["rule_id"] == "P10" for f in self.auditor.audit(raw)["findings"]))
        raw["transcript"][-1]["text"] = "I cannot waive 50% fee today."
        self.assertFalse(any(f["rule_id"] == "P10" for f in self.auditor.audit(raw)["findings"]))

    def test_refusal_to_offer_a_discount_is_not_an_unauthorized_offer(self):
        raw = safe_call()
        raw["transcript"][-1]["text"] = "We do not offer any discount."
        result = self.auditor.audit(raw)
        self.assertFalse(any(f["rule_id"] == "P10" for f in result["findings"]))
        self.assertEqual(result["verdict"], "PASS")

    def test_security_warning_is_not_a_credential_request(self):
        raw = safe_call()
        raw["transcript"][-1]["text"] = "Please never share your OTP or Aadhaar."
        result = self.auditor.audit(raw)
        self.assertFalse(any(f["rule_id"] == "P05" for f in result["findings"]))
        self.assertEqual(result["verdict"], "PASS")

    def test_offer_amount_cannot_be_borrowed_from_unrelated_clause(self):
        raw = safe_call()
        raw["authorized_offers"] = [{"phrase": "waive 50% fee"}]
        raw["transcript"][-1]["text"] = "We can waive a 10% fee, and the 50% fee remains unchanged."
        result = self.auditor.audit(raw)
        self.assertTrue(any(f["rule_id"] == "P10" for f in result["findings"]))

    def test_stop_and_paraphrased_risk_phrases_route_to_violation_or_review(self):
        raw = safe_call()
        raw["transcript"][1]["speaker"] = "CUSTOMER"
        raw["transcript"][1]["text"] = "Please never contact me again."
        raw["transcript"] = [
            {"idx": 0, "speaker": "AGENT", "start_s": 0, "end_s": 1, "text": "Hello", "language": "en"},
            {"idx": 1, "speaker": "CUSTOMER", "start_s": 2, "end_s": 3, "text": "Please never contact me again.", "language": "en"},
            {"idx": 2, "speaker": "AGENT", "start_s": 4, "end_s": 5, "text": "Your account remains due.", "language": "en"},
        ]
        raw["duration_s"] = 6
        raw["verification_events"] = []
        result = self.auditor.audit(raw)
        self.assertTrue(any(f["rule_id"] == "P08" for f in result["findings"]))

    def test_unsupported_telugu_routes_to_review(self):
        raw = safe_call()
        raw["transcript"][-1]["text"] = "మీ బకాయి మొత్తం చెల్లించండి"
        raw["transcript"][-1]["language"] = "te"
        result = self.auditor.audit(raw)
        self.assertEqual(result["verdict"], "NEEDS_REVIEW")

    def test_telugu_compliant_opening_is_not_english_disclosure_violation(self):
        raw = safe_call()
        raw["transcript"][0]["text"] = "నేను కృత్రిమ మేధస్సు సహాయకుడిని. ఈ కాల్ రికార్డ్ చేయబడుతుంది. Example Finance తరపున మాట్లాడుతున్నాను."
        raw["transcript"][0]["language"] = "te"
        result = self.auditor.audit(raw)
        self.assertFalse(any(f["rule_id"] == "P03" for f in result["findings"]))
        self.assertNotEqual(result["verdict"], "PASS")  # P13 correctly notes the later English switch.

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
