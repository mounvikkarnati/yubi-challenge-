import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SubmissionFormatTests(unittest.TestCase):
    def test_report_follows_required_template_and_word_limit(self):
        report = (ROOT / "SUBMISSION.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(report.split()), 800)
        for heading in (
            "# Problem 4 – AI Voice Agent Safety & Invariant Verification",
            "## 1. Problem Definition",
            "## 2. Solution Approach with usecase",
            "## 3. User Interface Design wherever applicable",
            "## 4. System Architecture & Technical Approach",
            "## 5. Invariants, Concurrency & Edge Conditions",
            "## 6. Empirical Benchmarks & Performance Metrics",
            "## 7. Trade-Off Analysis & Scalability Limits",
            "## 8. AI Assistance Audit Log (Mandatory)",
        ):
            self.assertIn(heading, report)
        target = re.search(r"\*\*Target Commit Hash:\*\* ([0-9a-f]{40})", report)
        self.assertIsNotNone(target)


if __name__ == "__main__":
    unittest.main()
