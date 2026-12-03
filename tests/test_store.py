import copy
from concurrent.futures import ThreadPoolExecutor
import multiprocessing
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from engine import Auditor
from policy import load_policy
from store import AuditStore
from trust import sign_context
from support import POLICY_PATH, TEST_KEY, safe_call, unsafe_call


def _process_save(db_path, outcome, queue):
    from store import AuditStore
    queue.put(AuditStore(db_path).save_once(outcome)[1])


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

    def test_batch_save_preserves_create_and_duplicate_semantics(self):
        first = self.auditor.audit(safe_call())
        second_raw = copy.deepcopy(safe_call())
        second_raw["call_id"] = "clean-batch-2"
        second_raw["event_id"] = "evt-clean-batch-2"
        second = self.auditor.audit(second_raw)
        results = self.store.save_many([first, second, first])
        self.assertEqual([status for _, status in results], ["CREATED", "CREATED", "DUPLICATE"])
        self.assertEqual(self.store.counts()["audits"], 2)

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

    def test_repeated_payload_conflict_is_audited_once(self):
        raw = safe_call()
        self.store.save_once(self.auditor.audit(raw))
        changed = copy.deepcopy(raw)
        changed["transcript"][-1]["text"] = "Different payload"
        outcome = self.auditor.audit(changed)
        results = [self.store.save_once(outcome) for _ in range(3)]
        self.assertEqual([status for _, status in results], ["CONFLICT"] * 3)
        self.assertTrue(all(result["verdict"] == "NEEDS_REVIEW" for result, _ in results))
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

    def test_same_input_under_new_policy_creates_revision(self):
        outcome = self.auditor.audit(safe_call())
        self.store.save_once(outcome)
        revised = dict(outcome, policy_hash="sha256:new-policy", policy_version="new")
        result, status = self.store.save_once(revised)
        self.assertEqual(status, "REVISION")
        self.assertEqual(result["revision"], 2)
        self.assertEqual(len(self.store.history("demo", "clean-001")), 2)

    def test_aggregate_rule_rate_counts_calls_not_duplicate_findings(self):
        outcome = self.auditor.audit(unsafe_call())
        self.store.save_once(outcome)
        report = self.store.aggregate_report()
        for details in report["violation_rate_by_rule"].values():
            self.assertLessEqual(details["violation_rate"], 1.0)

    def test_signed_nonce_replay_for_another_event_routes_to_review(self):
        first_raw = safe_call()
        first_raw["context_envelope"] = sign_context(first_raw, TEST_KEY, nonce="reused-nonce")
        self.store.save_once(self.auditor.audit(first_raw))
        second_raw = safe_call()
        second_raw["call_id"] = "different-call"
        second_raw["event_id"] = "different-event"
        second_raw["context_envelope"] = sign_context(second_raw, TEST_KEY, nonce="reused-nonce")
        result, status = self.store.save_once(self.auditor.audit(second_raw))
        self.assertEqual(status, "CONFLICT")
        self.assertEqual(result["verdict"], "NEEDS_REVIEW")
        self.assertIn("nonce", result["review_reasons"][0])

    def test_multi_process_duplicate_delivery_creates_one_audit(self):
        outcome = self.auditor.audit(safe_call())
        context = multiprocessing.get_context("fork")
        queue = context.Queue()
        processes = [context.Process(target=_process_save, args=(str(self.path), outcome, queue)) for _ in range(4)]
        for process in processes: process.start()
        statuses = [queue.get(timeout=20) for _ in processes]
        for process in processes: process.join(20)
        self.assertEqual(statuses.count("CREATED"), 1)
        self.assertEqual(statuses.count("DUPLICATE"), 3)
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
