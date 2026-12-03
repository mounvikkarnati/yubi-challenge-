import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.cli import run
from support import POLICY_PATH, safe_call, unsafe_call


class CliIntegrationTests(unittest.TestCase):
    def test_jsonl_sample_runs_to_persisted_summary(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "voiceguard.sqlite3"
            input_path = Path(temp) / "signed.jsonl"
            input_path.write_text("\n".join(json.dumps(item) for item in (safe_call(), unsafe_call())) + "\n")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                summary = run(input_path, db, POLICY_PATH)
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

    def test_reprocessing_same_call_after_policy_change_reports_revision(self):
        with tempfile.TemporaryDirectory() as temp:
            call_path = Path(temp) / "calls.jsonl"
            call_path.write_text(json.dumps(safe_call()) + "\n")
            policy = json.loads(POLICY_PATH.read_text())
            policy["version"] = "test-revision"
            policy_path = Path(temp) / "policy.json"
            policy_path.write_text(json.dumps(policy))
            db = Path(temp) / "audit.sqlite3"
            with contextlib.redirect_stdout(io.StringIO()):
                first = run(call_path, db, POLICY_PATH)
                second = run(call_path, db, policy_path)
            self.assertEqual(first["ingestion"]["CREATED"], 1)
            self.assertEqual(second["ingestion"]["REVISION"], 1)


if __name__ == "__main__":
    unittest.main()
