import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("burst", ROOT / "tests" / "benchmarks" / "burst.py")
burst = importlib.util.module_from_spec(spec)
spec.loader.exec_module(burst)
sys.path.insert(0, str(ROOT / "src"))
from voiceguard.engine import Auditor
from voiceguard.policy import load_policy
from support import POLICY_PATH, safe_call


class BurstRunnerTests(unittest.TestCase):
    def test_scheduled_calls_complete_with_bounded_workers(self):
        report = burst.run_rate(Auditor(load_policy(POLICY_PATH)), [safe_call()], 6, 100.0, 2)
        self.assertEqual(report["calls"], 6)
        self.assertEqual(report["workers"], 2)
        self.assertEqual(sum(report["verdicts"].values()), 6)
        self.assertGreater(report["achieved_completions_per_second"], 0)


if __name__ == "__main__":
    unittest.main()
