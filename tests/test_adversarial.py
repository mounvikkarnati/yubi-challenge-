import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.engine import Auditor
from voiceguard.policy import load_policy
from support import POLICY_PATH

ROOT = Path(__file__).resolve().parents[1]

class AdversarialReviewExamples(unittest.TestCase):
    def test_review_examples_are_detected_or_routed_to_review(self):
        calls = [json.loads(line) for line in (ROOT / "tests/fixtures/adversarial.jsonl").read_text().splitlines()]
        labels = [json.loads(line) for line in (ROOT / "tests/fixtures/adversarial.labels.jsonl").read_text().splitlines()]
        auditor = Auditor(load_policy(POLICY_PATH))
        self.assertEqual(len(calls), 4)
        for call, label in zip(calls, labels):
            result = auditor.audit(call)
            found = {item["rule_id"] for item in result["findings"]}
            self.assertTrue(set(label["rule_ids"]).issubset(found), call["call_id"])
            if label["expected_review"]:
                self.assertEqual(result["verdict"], "NEEDS_REVIEW", call["call_id"])

if __name__ == "__main__": unittest.main()
