import copy
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.models import InputError, parse_call
from voiceguard.trust import verify_context
from support import safe_call


class ModelValidationTests(unittest.TestCase):
    def test_trusted_context_requires_a_valid_hmac(self):
        raw = safe_call()
        self.assertEqual(verify_context(raw)[0], True)
        tampered = copy.deepcopy(raw)
        tampered["dnc"] = True
        self.assertFalse(verify_context(tampered)[0])
        self.assertFalse(verify_context(raw, key=b"")[0])

    def test_valid_call_parses_and_normalizes_currency(self):
        call = parse_call(safe_call())
        self.assertEqual(call.transcript[0].idx, 0)
        self.assertEqual(call.loan_ground_truth["outstanding_amount"], "12500")

    def test_non_contiguous_turns_are_rejected(self):
        raw = safe_call()
        raw["transcript"][1]["idx"] = 4
        with self.assertRaises(InputError):
            parse_call(raw)

    def test_timestamp_after_duration_is_rejected(self):
        raw = safe_call()
        raw["transcript"][-1]["end_s"] = 40
        with self.assertRaises(InputError):
            parse_call(raw)

    def test_metadata_claim_does_not_create_verification_event(self):
        raw = safe_call()
        raw["verification_events"] = []
        call = parse_call(raw)
        self.assertEqual(call.verification_events, ())
        self.assertTrue(call.metadata["verification_claimed"])


if __name__ == "__main__":
    unittest.main()
