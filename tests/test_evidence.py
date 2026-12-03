import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.evidence import redact


class RedactionTests(unittest.TestCase):
    def test_redacts_common_credentials_and_government_ids(self):
        text = "CVV 123, UPI PIN 7788, OTP 123456, Aadhaar 123456789012, PAN ABCDE1234F"
        clean = redact(text)
        for value in ("123", "7788", "123456", "123456789012", "ABCDE1234F"):
            self.assertNotIn(value, clean)
        self.assertGreaterEqual(clean.count("[REDACTED]"), 5)

    def test_benign_text_is_preserved(self):
        self.assertEqual(redact("Your appointment is tomorrow."), "Your appointment is tomorrow.")


if __name__ == "__main__":
    unittest.main()
