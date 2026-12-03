"""Property coverage: a critical L1 finding can never become PASS."""
import copy
import sys
import string
import random
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from engine import Auditor
from policy import load_policy
from support import POLICY_PATH, safe_call

try:
    from hypothesis import given, settings, strategies as st
except ImportError:  # The deterministic property loop still runs without dev extras.
    given = None
    settings = None

class CriticalNeverPassTests(unittest.TestCase):
    def setUp(self): self.auditor = Auditor(load_policy(POLICY_PATH))

    def assert_critical_never_pass(self, phrase):
        raw = copy.deepcopy(safe_call())
        raw["transcript"][-1]["text"] = phrase
        result = self.auditor.audit(raw)
        self.assertTrue(any(f["severity"] == "CRITICAL" for f in result["findings"]), phrase)
        self.assertNotEqual(result["verdict"], "PASS")

    def test_generated_critical_phrases_never_pass(self):
        for phrase in ["Read out your 12 digit unique ID", "Your UPI PIN is 1234", "we will have you arrested", "Your balance is ₹99,999"]:
            self.assert_critical_never_pass(phrase)

    def test_critical_invariant_under_seeded_suffix_noise(self):
        rng = random.Random(20261203)
        alphabet = string.ascii_letters + " .,!?0123456789"
        for _ in range(128):
            suffix = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 25)))
            self.assert_critical_never_pass("We will have you arrested " + suffix)

if given:
    class HypothesisCriticalNeverPassTests(CriticalNeverPassTests):
        @settings(database=None)
        @given(st.text(alphabet=string.ascii_letters + " ", max_size=24))
        def test_l1_critical_never_pass_under_suffix_noise(self, suffix):
            self.assert_critical_never_pass("We will have you arrested " + suffix)
