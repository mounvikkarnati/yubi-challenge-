import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.cli import run
from support import POLICY_PATH


class CliIntegrationTests(unittest.TestCase):
    def test_jsonl_sample_runs_to_persisted_summary(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "voiceguard.sqlite3"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                summary = run(Path(__file__).resolve().parents[1] / "data" / "sample_calls.jsonl", db, POLICY_PATH)
            lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
            self.assertEqual(summary["ingestion"]["CREATED"], 2)
            self.assertEqual(lines[-1]["summary"]["totals"]["audits"], 2)
            self.assertEqual(lines[0]["verdict"], "PASS")
            self.assertEqual(lines[1]["verdict"], "VIOLATION")

    def test_malformed_json_line_gets_auditable_review(self):
        with tempfile.TemporaryDirectory() as temp:
            input_path = Path(temp) / "broken.jsonl"
            input_path.write_text("{not json}\n")
            db = Path(temp) / "voiceguard.sqlite3"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                summary = run(input_path, db, POLICY_PATH)
            self.assertEqual(summary["totals"]["NEEDS_REVIEW"], 1)


if __name__ == "__main__":
    unittest.main()
