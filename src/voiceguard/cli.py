"""One-command JSONL audit runner."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .engine import Auditor
from .policy import PolicyError, load_policy
from .store import AuditStore


def run(input_path: Path, db_path: Path, policy_path: Path) -> dict:
    policy = load_policy(policy_path)
    auditor, store = Auditor(policy), AuditStore(db_path)
    statuses = {"CREATED": 0, "DUPLICATE": 0, "REVISION": 0, "CONFLICT": 0}
    with input_path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                raw = {"invalid_json_line": line_number, "error": str(exc)}
            outcome, status = store.save_once(auditor.audit(raw))
            statuses[status] += 1
            print(json.dumps(outcome, ensure_ascii=False, sort_keys=True))
    aggregate = store.aggregate_report()
    for rule in policy.rules:
        if rule.enabled:
            aggregate["violation_rate_by_rule"].setdefault(
                rule.id, {"violations": 0, "calls": aggregate["evaluations"], "violation_rate": 0.0})
    summary = {"policy_version": policy.version, "policy_hash": policy.content_hash,
               "ingestion": statuses, "totals": store.counts(),
               "aggregate_report": aggregate}
    print(json.dumps({"summary": summary}, sort_keys=True))
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit diarized AI voice-agent calls")
    parser.add_argument("--input", type=Path, required=True, help="JSONL call records")
    parser.add_argument("--db", type=Path, default=Path("voiceguard.sqlite3"), help="SQLite ledger path")
    parser.add_argument("--policy", type=Path, default=Path(__file__).resolve().parents[2] / "policies" / "2026.12.1.json")
    args = parser.parse_args(argv)
    try:
        run(args.input, args.db, args.policy)
    except (OSError, PolicyError) as exc:
        print(json.dumps({"processing_status": "FAILED", "verdict": "NEEDS_REVIEW", "error": str(exc)}), file=sys.stderr)
        return 2
    return 0
