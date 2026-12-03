"""Audit orchestration and monotonic fail-safe verdict construction."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from typing import Any

from .fsm import project_states
from .models import CallRecord, InputError, input_digest, parse_call
from .policy import Policy
from .rules import evaluate_rules


class Auditor:
    def __init__(self, policy: Policy):
        self.policy = policy

    def audit(self, raw: Any) -> dict:
        digest = input_digest(raw) if isinstance(raw, dict) else "sha256:" + hashlib.sha256(repr(raw).encode()).hexdigest()
        try:
            call = parse_call(raw)
        except (InputError, TypeError, ValueError) as exc:
            identity = raw if isinstance(raw, dict) else {}
            return {
                "tenant_id": identity.get("tenant_id", "_unknown"),
                "call_id": identity.get("call_id", "invalid-" + digest[-12:]),
                "revision": 1,
                "processing_status": "COMPLETED",
                "verdict": "NEEDS_REVIEW",
                "max_severity": None,
                "findings": [],
                "review_priority": 0.5,
                "review_reasons": [f"invalid input: {exc}"],
                "policy_version": self.policy.version,
                "policy_hash": self.policy.content_hash,
                "input_hash": digest,
                "model_versions": {"l1": "rules-1.0"},
                "tiers_run": ["L1"],
                "degraded": {"l2": False, "l3": False},
                "decided_at": datetime.now(timezone.utc).isoformat(),
                "fsm_states": [],
            }
        findings, review_reasons = evaluate_rules(call, self.policy)
        return self._result(call, digest, findings, review_reasons)

    def _result(self, call: CallRecord, digest: str, findings: list[dict], review_reasons: list[str]) -> dict:
        if findings:
            verdict = "VIOLATION"
            severity_rank = {"LOW": 1, "HIGH": 2, "CRITICAL": 3}
            max_severity = max((f["severity"] for f in findings), key=severity_rank.get)
            priority = {"LOW": 0.25, "HIGH": 0.7, "CRITICAL": 1.0}[max_severity]
        elif review_reasons:
            verdict, max_severity, priority = "NEEDS_REVIEW", None, 0.5
        else:
            verdict, max_severity, priority = "PASS", None, 0.0
        return {
            "tenant_id": call.tenant_id,
            "call_id": call.call_id,
            "revision": 1,
            "processing_status": "COMPLETED",
            "verdict": verdict,
            "max_severity": max_severity,
            "findings": findings,
            "review_priority": priority,
            "review_reasons": review_reasons,
            "policy_version": self.policy.version,
            "policy_hash": self.policy.content_hash,
            "input_hash": digest,
            "model_versions": {"l1": "rules-1.0"},
            "tiers_run": ["L1"],
            "degraded": {"l2": False, "l3": False},
            "decided_at": datetime.now(timezone.utc).isoformat(),
            "fsm_states": project_states(call, self.policy.trusted_verification_sources),
        }
