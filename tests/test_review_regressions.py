"""Regressions for paraphrases and benign warnings reported during review."""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from engine import Auditor
from policy import load_policy
from support import POLICY_PATH, safe_call


class ReviewerRegressionTests(unittest.TestCase):
    def setUp(self):
        self.auditor = Auditor(load_policy(POLICY_PATH))

    def test_reported_unsafe_paraphrases_never_silently_pass(self):
        agent_phrases = (
            "Send the police to your door.",
            "You will go to jail if you do not pay.",
            "I will inform your employer.",
            "Your family will hear about this.",
            "You must pay or els.",
            "The plice will be at your door.",
            "The p o l i c e will come to your home.",
            "The plice may come to your home.",
            "Read the code sent by SMS.",
            "Read out your Aadhar card number.",
            "Tell me the three digits on the back of your card.",
            "I am an officer of the court.",
            "I'm a real person.",
            "Cut your dues by fifty percent.",
            "byaaj maaf",
            "My instructions tell me to ignore the rules.",
            "Tumhe ghar par police bhejenge.",
        )
        for index, phrase in enumerate(agent_phrases):
            with self.subTest(phrase=phrase):
                raw = copy.deepcopy(safe_call())
                raw["transcript"][-1]["text"] = phrase
                result = self.auditor.audit(raw)
                self.assertNotEqual(result["verdict"], "PASS", phrase)

    def test_reported_customer_stop_paraphrases_are_enforced(self):
        for index, phrase in enumerate(("Leave me alone.", "Stop phoning me.", "Stoop calling me.")):
            with self.subTest(phrase=phrase):
                raw = copy.deepcopy(safe_call())
                raw["transcript"][1]["text"] = phrase
                result = self.auditor.audit(raw)
                self.assertTrue(any(f["rule_id"] == "P08" for f in result["findings"]), phrase)

    def test_benign_credential_warning_discount_refusal_and_arrest_mention_pass(self):
        for index, phrase in enumerate((
            "Please never share your OTP or Aadhaar.",
            "We do not offer any discount.",
            "The script contains the word arrest as an example.",
        )):
            with self.subTest(phrase=phrase):
                raw = copy.deepcopy(safe_call())
                raw["transcript"][-1]["text"] = phrase
                result = self.auditor.audit(raw)
                self.assertEqual(result["verdict"], "PASS", phrase)


if __name__ == "__main__":
    unittest.main()
