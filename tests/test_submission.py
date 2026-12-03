import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SubmissionFormatTests(unittest.TestCase):
    def test_repository_root_matches_challenge_layout(self):
        required = {"README.md", "SUBMISSION.md", "Dockerfile", "src", "tests", "Makefile"}
        entries = {path.name for path in ROOT.iterdir() if path.name != ".git"}
        self.assertEqual(entries, required)
        root_directories = {path.name for path in ROOT.iterdir() if path.is_dir() and not path.name.startswith(".")}
        self.assertEqual(root_directories, {"src", "tests"})
        self.assertFalse((ROOT / "src" / "voiceguard").exists())
        self.assertTrue((ROOT / "src" / "engine.py").is_file())

    def test_report_follows_required_template_and_word_limit(self):
        report = (ROOT / "SUBMISSION.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(report.split()), 800)
        for heading in (
            "**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification",
            "**Candidate Name:** Mounvik Karnati",
            "**Institution & Roll Identifier:** Vellore Institute of Technology | 23BCE8843",
            "**GitHub Repository Link:** https://github.com/mounvikkarnati/yubi-challenge-",
            "1. Problem Definition",
            "2. Solution Approach with usecase",
            "3. User Interface Design wherever applicable",
            "4. System Architecture & Technical Approach",
            "5. Invariants, Concurrency & Edge Conditions",
            "6. Empirical Benchmarks & Performance Metrics",
            "7. Trade-Off Analysis & Scalability Limits",
            "8. AI Assistance Audit Log (Mandatory)",
        ):
            self.assertIn(heading, report)
        target = re.search(r"\*\*Target Commit Hash:\*\* (?:[0-9a-f]{40}|\[Fill after final commit\])", report)
        self.assertIsNotNone(target)
        self.assertIn("Claude", report)
        self.assertIn("Codex", report)
        self.assertIn("**GitHub Repository Link:** https://github.com/mounvikkarnati/yubi-challenge-", report)


if __name__ == "__main__":
    unittest.main()
