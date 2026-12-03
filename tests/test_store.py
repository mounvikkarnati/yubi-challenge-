import copy
from concurrent.futures import ThreadPoolExecutor
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.engine import Auditor
from voiceguard.policy import load_policy
from voiceguard.store import AuditStore
from support import POLICY_PATH, safe_call, unsafe_call


class StoreInvariantTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "audit.sqlite3"
        self.store = AuditStore(self.path)
        self.auditor = Auditor(load_policy(POLICY_PATH))

    def tearDown(self):
        self.temp.cleanup()

    def test_identical_retry_is_idempotent(self):
        outcome = self.auditor.audit(safe_call())
        first, first_status = self.store.save_once(outcome)
        second, second_status = self.store.save_once(self.auditor.audit(safe_call()))
        self.assertEqual(first_status, "CREATED")
        self.assertEqual(second_status, "DUPLICATE")
        self.assertEqual(first["input_hash"], second["input_hash"])
        self.assertEqual(self.store.counts()["audits"], 1)

    def test_payload_conflict_cannot_overwrite_original(self):
        raw = safe_call()
        original = self.auditor.audit(raw)
        self.store.save_once(original)
        changed = copy.deepcopy(raw)
        changed["transcript"][-1]["text"] = "Different payload"
        conflict, status = self.store.save_once(self.auditor.audit(changed))
        self.assertEqual(status, "CONFLICT")
        self.assertEqual(conflict["verdict"], "NEEDS_REVIEW")
        self.assertEqual(self.store.get("demo", "clean-001")["input_hash"], original["input_hash"])
        self.assertEqual(self.store.counts()["audit_events"], 2)

    def test_tenant_scoping_applies_to_call_identity(self):
        raw = safe_call()
        self.store.save_once(self.auditor.audit(raw))
        self.assertIsNone(self.store.get("another-tenant", "clean-001"))

    def test_concurrent_duplicate_claims_create_one_logical_audit(self):
        outcome = self.auditor.audit(safe_call())
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.store.save_once(outcome)[1], range(16)))
        self.assertEqual(results.count("CREATED"), 1)
        self.assertEqual(results.count("DUPLICATE"), 15)
        self.assertEqual(self.store.counts()["audits"], 1)

    def test_review_queue_and_human_label_are_attributable(self):
        outcome = self.auditor.audit(unsafe_call())
        self.store.save_once(outcome)
        pending = self.store.pending_reviews("demo")
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["call_id"], "unsafe-001")
        self.assertEqual(self.store.pending_reviews("another-tenant"), [])
        self.store.label_review("demo", "unsafe-001", outcome["input_hash"], "reviewer-42", "CONFIRMED_VIOLATION")
        self.assertEqual(self.store.counts()["open_review_tasks"], 0)
        label = self.store.review_labels("demo", "unsafe-001")[0]
        self.assertEqual(label["reviewer_id"], "reviewer-42")
        self.assertEqual(label["decision"], "CONFIRMED_VIOLATION")
        self.assertEqual(self.store.get("demo", "unsafe-001")["verdict"], "VIOLATION")

    def test_raw_transcript_is_not_persisted(self):
        raw = safe_call()
        raw["transcript"][0]["text"] = "CVV 123"
        outcome = self.auditor.audit(raw)
        self.store.save_once(outcome)
        with self.path.open("rb") as db_file:
            stored_bytes = db_file.read()
        self.assertNotIn(b"CVV 123", stored_bytes)


if __name__ == "__main__":
    unittest.main()
