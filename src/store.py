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
        connection.execute("PRAGMA busy_timeout=10000")
        try:
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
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
                CREATE TABLE IF NOT EXISTS audit_revisions (
                    tenant_id TEXT NOT NULL,
                    call_id TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    input_hash TEXT NOT NULL,
                    policy_hash TEXT NOT NULL,
                    verdict_json TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (tenant_id, call_id, revision),
                    UNIQUE (tenant_id, call_id, input_hash, policy_hash)
                );
                INSERT OR IGNORE INTO audit_revisions(tenant_id,call_id,revision,input_hash,policy_hash,verdict_json,created_at)
                    SELECT tenant_id,call_id,1,input_hash,policy_hash,verdict_json,created_at FROM audit_verdicts;
                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    call_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    input_hash TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS conflict_event_keys (
                    tenant_id TEXT NOT NULL,
                    call_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    input_hash TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, call_id, event_type, input_hash)
                );
                CREATE TABLE IF NOT EXISTS context_nonces (
                    tenant_id TEXT NOT NULL,
                    nonce_hash TEXT NOT NULL,
                    call_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (tenant_id, nonce_hash)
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
            try:
                result = self._save_one(db, outcome)
                db.execute("COMMIT")
                return result
            except Exception:
                db.execute("ROLLBACK")
                raise

    def save_many(self, outcomes: list[dict]) -> list[tuple[dict, str]]:
        """Persist a batch atomically, amortizing SQLite connection and commit cost."""
        if not outcomes:
            return []
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                results = [self._save_one(db, outcome) for outcome in outcomes]
                db.execute("COMMIT")
                return results
            except Exception:
                db.execute("ROLLBACK")
                raise

    def _save_one(self, db: sqlite3.Connection, outcome: dict) -> tuple[dict, str]:
        tenant, call_id = outcome["tenant_id"], outcome["call_id"]
        rows = db.execute("SELECT revision,input_hash,policy_hash,verdict_json FROM audit_revisions WHERE tenant_id=? AND call_id=? ORDER BY revision DESC", (tenant, call_id)).fetchall()
        matching = next((row for row in rows if row["input_hash"] == outcome["input_hash"] and row["policy_hash"] == outcome["policy_hash"]), None)
        if matching:
            return json.loads(matching["verdict_json"]), "DUPLICATE"
        latest = rows[0] if rows else None
        if latest and latest["input_hash"] != outcome["input_hash"]:
            conflict = dict(outcome)
            conflict.update(processing_status="CONFLICT", verdict="NEEDS_REVIEW", findings=[],
                            review_reasons=["call_id already exists with a different input hash"], review_priority=1.0)
            self._record_conflict_event(db, tenant, call_id, "PAYLOAD_CONFLICT", outcome["input_hash"],
                                        {"existing_hash": latest["input_hash"]})
            db.execute("INSERT OR IGNORE INTO review_tasks(tenant_id,call_id,input_hash,priority,state) VALUES(?,?,?,?, 'OPEN')", (tenant, call_id, outcome["input_hash"], 1.0))
            return conflict, "CONFLICT"
        nonce_hash = outcome.get("context_nonce_hash")
        event_id = outcome.get("context_event_id")
        if nonce_hash and event_id:
            nonce = db.execute("SELECT call_id,event_id FROM context_nonces WHERE tenant_id=? AND nonce_hash=?", (tenant, nonce_hash)).fetchone()
            if nonce and (nonce["call_id"] != call_id or nonce["event_id"] != event_id):
                replay = dict(outcome)
                replay.update(processing_status="CONFLICT", verdict="NEEDS_REVIEW", findings=[],
                             review_reasons=["signed context nonce was already used for a different event"], review_priority=1.0)
                self._record_conflict_event(db, tenant, call_id, "CONTEXT_NONCE_REPLAY", outcome["input_hash"],
                                            {"event_id": event_id})
                db.execute("INSERT OR IGNORE INTO review_tasks(tenant_id,call_id,input_hash,priority,state) VALUES(?,?,?,?, 'OPEN')", (tenant, call_id, outcome["input_hash"], 1.0))
                return replay, "CONFLICT"
            if nonce is None:
                db.execute("INSERT INTO context_nonces(tenant_id,nonce_hash,call_id,event_id) VALUES(?,?,?,?)", (tenant, nonce_hash, call_id, event_id))
        revision = (latest["revision"] + 1) if latest else 1
        saved = dict(outcome, revision=revision)
        payload = json.dumps(saved, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        db.execute("INSERT INTO audit_revisions(tenant_id,call_id,revision,input_hash,policy_hash,verdict_json) VALUES(?,?,?,?,?,?)", (tenant, call_id, revision, saved["input_hash"], saved["policy_hash"], payload))
        db.execute("INSERT OR REPLACE INTO audit_verdicts(tenant_id,call_id,input_hash,policy_hash,verdict_json) VALUES(?,?,?,?,?)", (tenant, call_id, saved["input_hash"], saved["policy_hash"], payload))
        db.execute("INSERT INTO audit_events(tenant_id,call_id,event_type,input_hash,detail_json) VALUES(?,?,?,?,?)", (tenant, call_id, "VERDICT_CREATED" if revision == 1 else "POLICY_REVISION_CREATED", saved["input_hash"], json.dumps({"verdict": saved["verdict"], "revision": revision}, sort_keys=True)))
        if saved["verdict"] != "PASS":
            db.execute("INSERT OR IGNORE INTO review_tasks(tenant_id,call_id,input_hash,priority,state) VALUES(?,?,?,?, 'OPEN')", (tenant, call_id, saved["input_hash"], saved["review_priority"]))
        db.execute("INSERT INTO outbox(tenant_id,call_id,event_type,payload_json) VALUES(?,?,?,?)", (tenant, call_id, "AUDIT_COMPLETED", payload))
        return saved, "CREATED" if revision == 1 else "REVISION"

    @staticmethod
    def _record_conflict_event(db: sqlite3.Connection, tenant: str, call_id: str,
                               event_type: str, input_hash: str, detail: dict) -> None:
        cursor = db.execute(
            "INSERT OR IGNORE INTO conflict_event_keys(tenant_id,call_id,event_type,input_hash) VALUES(?,?,?,?)",
            (tenant, call_id, event_type, input_hash),
        )
        if cursor.rowcount:
            db.execute("INSERT INTO audit_events(tenant_id,call_id,event_type,input_hash,detail_json) VALUES(?,?,?,?,?)",
                       (tenant, call_id, event_type, input_hash, json.dumps(detail, sort_keys=True)))

    def get(self, tenant_id: str, call_id: str) -> dict | None:
        with self._connect() as db:
            row = db.execute("SELECT verdict_json FROM audit_revisions WHERE tenant_id=? AND call_id=? ORDER BY revision DESC LIMIT 1", (tenant_id, call_id)).fetchone()
        return json.loads(row[0]) if row else None

    def history(self, tenant_id: str, call_id: str) -> list[dict]:
        with self._connect() as db:
            rows = db.execute("SELECT verdict_json FROM audit_revisions WHERE tenant_id=? AND call_id=? ORDER BY revision", (tenant_id, call_id)).fetchall()
        return [json.loads(row[0]) for row in rows]

    def aggregate_report(self, tenant_id: str | None = None) -> dict:
        with self._connect() as db:
            where, args = ("WHERE tenant_id=?", (tenant_id,)) if tenant_id else ("", ())
            rows = db.execute(f"SELECT verdict_json FROM audit_revisions {where}", args).fetchall()
            review_where, review_args = ("WHERE tenant_id=? AND state='OPEN'", (tenant_id,)) if tenant_id else ("WHERE state='OPEN'", ())
            queue = db.execute(f"SELECT COUNT(*) FROM review_tasks {review_where}", review_args).fetchone()[0]
        by_rule_calls: dict[str, set[tuple[str, str, int]]] = {}
        by_agent: dict[str, dict[str, int]] = {}
        for index, row in enumerate(rows):
            item = json.loads(row[0])
            agent = item.get("agent_version", "unknown")
            by_agent.setdefault(agent, {}).setdefault(item["verdict"], 0)
            by_agent[agent][item["verdict"]] += 1
            identity = (item["tenant_id"], item["call_id"], item.get("revision", 1))
            for rule_id in {finding["rule_id"] for finding in item.get("findings", [])}:
                by_rule_calls.setdefault(rule_id, set()).add(identity)
        by_rule = {rule_id: {"violations": len(identities), "calls": len(rows),
                             "violation_rate": len(identities) / max(1, len(rows))}
                   for rule_id, identities in by_rule_calls.items()}
        return {"evaluations": len(rows), "violation_rate_by_rule": by_rule,
                "verdicts_by_agent_version": by_agent, "review_queue_size": queue}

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
            verdicts = db.execute("SELECT verdict_json FROM audit_revisions r WHERE revision=(SELECT MAX(r2.revision) FROM audit_revisions r2 WHERE r2.tenant_id=r.tenant_id AND r2.call_id=r.call_id)").fetchall()
            events = db.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
            outbox = db.execute("SELECT COUNT(*) FROM outbox WHERE published_at IS NULL").fetchone()[0]
            reviews = db.execute("SELECT COUNT(*) FROM review_tasks WHERE state='OPEN'").fetchone()[0]
        result = {"PASS": 0, "VIOLATION": 0, "NEEDS_REVIEW": 0}
        for row in verdicts:
            result[json.loads(row[0])["verdict"]] += 1
        result.update({"audits": len(verdicts), "audit_events": events, "pending_outbox": outbox, "open_review_tasks": reviews})
        return result
