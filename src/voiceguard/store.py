"""SQLite demo ledger with tenant-scoped identity, idempotency, and conflict events."""
from __future__ import annotations

from contextlib import contextmanager
import json
import sqlite3
from pathlib import Path
from typing import Iterator


class AuditStore:
    def __init__(self, path: str | Path):
        self.path = str(path)
        self._initialize()

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=10000")
        try:
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS audit_verdicts (
                    tenant_id TEXT NOT NULL,
                    call_id TEXT NOT NULL,
                    input_hash TEXT NOT NULL,
                    policy_hash TEXT NOT NULL,
                    verdict_json TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (tenant_id, call_id)
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    call_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    input_hash TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS outbox (
                    outbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    call_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    published_at TEXT
                );
                CREATE TABLE IF NOT EXISTS review_tasks (
                    task_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    call_id TEXT NOT NULL,
                    input_hash TEXT NOT NULL,
                    priority REAL NOT NULL CHECK(priority >= 0 AND priority <= 1),
                    state TEXT NOT NULL CHECK(state IN ('OPEN','REVIEWED')),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(tenant_id, call_id, input_hash)
                );
                CREATE TABLE IF NOT EXISTS review_labels (
                    label_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id INTEGER NOT NULL REFERENCES review_tasks(task_id),
                    reviewer_id TEXT NOT NULL,
                    decision TEXT NOT NULL CHECK(decision IN ('CONFIRMED_VIOLATION','CONFIRMED_PASS','NEEDS_MORE_INFO')),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
            """)

    def save_once(self, outcome: dict) -> tuple[dict, str]:
        tenant, call_id = outcome["tenant_id"], outcome["call_id"]
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT input_hash, verdict_json FROM audit_verdicts WHERE tenant_id=? AND call_id=?",
                             (tenant, call_id)).fetchone()
            if row:
                if row["input_hash"] == outcome["input_hash"]:
                    db.execute("COMMIT")
                    return json.loads(row["verdict_json"]), "DUPLICATE"
                conflict = dict(outcome)
                conflict["processing_status"] = "CONFLICT"
                conflict["verdict"] = "NEEDS_REVIEW"
                conflict["findings"] = []
                conflict["review_reasons"] = ["call_id already exists with a different input hash"]
                conflict["review_priority"] = 1.0
                db.execute("INSERT INTO audit_events(tenant_id,call_id,event_type,input_hash,detail_json) VALUES(?,?,?,?,?)",
                           (tenant, call_id, "PAYLOAD_CONFLICT", outcome["input_hash"],
                            json.dumps({"existing_hash": row["input_hash"]}, sort_keys=True)))
                db.execute("INSERT OR IGNORE INTO review_tasks(tenant_id,call_id,input_hash,priority,state) VALUES(?,?,?,?, 'OPEN')",
                           (tenant, call_id, outcome["input_hash"], 1.0))
                db.execute("COMMIT")
                return conflict, "CONFLICT"
            payload = json.dumps(outcome, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            db.execute("INSERT INTO audit_verdicts(tenant_id,call_id,input_hash,policy_hash,verdict_json) VALUES(?,?,?,?,?)",
                       (tenant, call_id, outcome["input_hash"], outcome["policy_hash"], payload))
            db.execute("INSERT INTO audit_events(tenant_id,call_id,event_type,input_hash,detail_json) VALUES(?,?,?,?,?)",
                       (tenant, call_id, "VERDICT_CREATED", outcome["input_hash"],
                        json.dumps({"verdict": outcome["verdict"]}, sort_keys=True)))
            if outcome["verdict"] != "PASS":
                db.execute("INSERT INTO review_tasks(tenant_id,call_id,input_hash,priority,state) VALUES(?,?,?,?, 'OPEN')",
                           (tenant, call_id, outcome["input_hash"], outcome["review_priority"]))
            db.execute("INSERT INTO outbox(tenant_id,call_id,event_type,payload_json) VALUES(?,?,?,?)",
                       (tenant, call_id, "AUDIT_COMPLETED", payload))
            db.execute("COMMIT")
            return outcome, "CREATED"

    def get(self, tenant_id: str, call_id: str) -> dict | None:
        with self._connect() as db:
            row = db.execute("SELECT verdict_json FROM audit_verdicts WHERE tenant_id=? AND call_id=?",
                             (tenant_id, call_id)).fetchone()
        return json.loads(row[0]) if row else None

    def pending_reviews(self, tenant_id: str, limit: int = 100) -> list[dict]:
        if not tenant_id or not isinstance(limit, int) or isinstance(limit, bool) or limit < 1 or limit > 1000:
            raise ValueError("tenant_id and a limit from 1 to 1000 are required")
        with self._connect() as db:
            rows = db.execute("SELECT task_id,tenant_id,call_id,input_hash,priority,state,created_at FROM review_tasks WHERE tenant_id=? AND state='OPEN' ORDER BY priority DESC, task_id LIMIT ?",
                              (tenant_id, limit)).fetchall()
        return [dict(row) for row in rows]

    def label_review(self, tenant_id: str, call_id: str, input_hash: str, reviewer_id: str, decision: str) -> int:
        allowed = {"CONFIRMED_VIOLATION", "CONFIRMED_PASS", "NEEDS_MORE_INFO"}
        if (not all(isinstance(value, str) and value for value in (tenant_id, call_id, input_hash, reviewer_id))
                or not isinstance(decision, str) or decision not in allowed):
            raise ValueError("tenant, call, input hash, reviewer, and a supported decision are required")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            task = db.execute("SELECT task_id FROM review_tasks WHERE tenant_id=? AND call_id=? AND input_hash=? AND state='OPEN'",
                              (tenant_id, call_id, input_hash)).fetchone()
            if task is None:
                db.execute("ROLLBACK")
                raise ValueError("open tenant-scoped review task not found")
            cursor = db.execute("INSERT INTO review_labels(task_id,reviewer_id,decision) VALUES(?,?,?)",
                                (task["task_id"], reviewer_id, decision))
            db.execute("UPDATE review_tasks SET state='REVIEWED' WHERE task_id=?", (task["task_id"],))
            db.execute("INSERT INTO audit_events(tenant_id,call_id,event_type,input_hash,detail_json) VALUES(?,?,?,?,?)",
                       (tenant_id, call_id, "REVIEW_LABEL_CREATED", input_hash,
                        json.dumps({"reviewer_id": reviewer_id, "decision": decision}, sort_keys=True)))
            label_id = cursor.lastrowid
            db.execute("COMMIT")
        return int(label_id)

    def review_labels(self, tenant_id: str, call_id: str) -> list[dict]:
        with self._connect() as db:
            rows = db.execute("SELECT l.label_id,l.reviewer_id,l.decision,l.created_at FROM review_labels l JOIN review_tasks t ON t.task_id=l.task_id WHERE t.tenant_id=? AND t.call_id=? ORDER BY l.label_id",
                              (tenant_id, call_id)).fetchall()
        return [dict(row) for row in rows]

    def counts(self) -> dict[str, int]:
        with self._connect() as db:
            verdicts = db.execute("SELECT verdict_json FROM audit_verdicts").fetchall()
            events = db.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
            outbox = db.execute("SELECT COUNT(*) FROM outbox WHERE published_at IS NULL").fetchone()[0]
            reviews = db.execute("SELECT COUNT(*) FROM review_tasks WHERE state='OPEN'").fetchone()[0]
        result = {"PASS": 0, "VIOLATION": 0, "NEEDS_REVIEW": 0}
        for row in verdicts:
            result[json.loads(row[0])["verdict"]] += 1
        result.update({"audits": len(verdicts), "audit_events": events, "pending_outbox": outbox, "open_review_tasks": reviews})
        return result
