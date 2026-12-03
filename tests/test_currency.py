import sys
import unittest
from decimal import Decimal
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.currency import extract_amounts, parse_indian_amount


class IndianAmountTests(unittest.TestCase):
    def test_lakh_and_crore_notation(self):
        self.assertEqual(parse_indian_amount("1.25", "lakh"), Decimal("125000.00"))
        self.assertEqual(parse_indian_amount("2", "crore"), Decimal("20000000"))

    def test_rupee_formats(self):
        self.assertEqual(extract_amounts("Pay ₹12,500 or Rs. 1.2 lakh"), [Decimal("12500"), Decimal("120000.0")])

    def test_non_currency_numbers_are_ignored(self):
        self.assertEqual(extract_amounts("Call after 2 days in 2026"), [])


if __name__ == "__main__":
    unittest.main()
