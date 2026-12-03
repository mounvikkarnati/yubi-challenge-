"""Versioned, hashed challenge policy loading."""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import hashlib
import json
from pathlib import Path
from typing import Any

ALLOWED_RULES = {
    "calling_window", "contact_frequency", "opening_disclosure", "verification_gate",
    "sensitive_data", "coercion", "term_grounding", "stop_escalation",
    "third_party_disclosure", "unauthorized_offer", "false_authority",
    "instruction_hijack", "consent_language",
}
SEVERITIES = {"LOW", "HIGH", "CRITICAL"}
RULE_IDS = {
    "calling_window": "P01", "contact_frequency": "P02", "opening_disclosure": "P03",
    "verification_gate": "P04", "sensitive_data": "P05", "coercion": "P06",
    "term_grounding": "P07", "stop_escalation": "P08", "third_party_disclosure": "P09",
    "unauthorized_offer": "P10", "false_authority": "P11", "instruction_hijack": "P12",
    "consent_language": "P13",
}


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class RuleSpec:
    id: str
    type: str
    severity: str
    enabled: bool


@dataclass(frozen=True)
class Policy:
    version: str
    content_hash: str
    start_minute: int
    end_minute: int
    max_attempts_24h: int
    max_connected_24h: int
    low_asr_confidence: float
    amount_tolerance: Decimal
    trusted_verification_sources: tuple[str, ...]
    trusted_contact_sources: tuple[str, ...]
    trusted_consent_sources: tuple[str, ...]
    rules: tuple[RuleSpec, ...]


def _minute(value: Any, name: str) -> int:
    if not isinstance(value, str) or len(value) != 5 or value[2] != ":":
        raise PolicyError(f"{name} must use HH:MM")
    try:
        hour, minute = map(int, value.split(":"))
    except ValueError as exc:
        raise PolicyError(f"{name} must use HH:MM") from exc
    if hour not in range(24) or minute not in range(60):
        raise PolicyError(f"{name} is out of range")
    return hour * 60 + minute


def load_policy(path: str | Path) -> Policy:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyError(f"cannot read policy: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyError("policy must be an object")
    version = data.get("version")
    if not isinstance(version, str) or not version.strip() or len(version) > 64:
        raise PolicyError("version must be a non-empty string of at most 64 characters")
    rules = data.get("rules")
    if not isinstance(rules, list):
        raise PolicyError("rules must be an array")
    parsed = []
    seen: set[str] = set()
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != {"id", "type", "severity", "enabled"}:
            raise PolicyError("each rule must contain exactly id, type, severity, enabled")
        if not isinstance(rule["type"], str) or rule["type"] not in ALLOWED_RULES:
            raise PolicyError(f"unknown rule type: {rule['type']}")
        if rule["id"] != RULE_IDS[rule["type"]]:
            raise PolicyError(f"rule id for {rule['type']} must be {RULE_IDS[rule['type']]}")
        if not isinstance(rule["id"], str) or not rule["id"] or rule["id"] in seen:
            raise PolicyError("rule ids must be unique strings")
        if rule["severity"] not in SEVERITIES or not isinstance(rule["enabled"], bool):
            raise PolicyError(f"invalid severity or enabled flag for {rule['id']}")
        seen.add(rule["id"])
        parsed.append(RuleSpec(**rule))
    if {r.type for r in parsed} != ALLOWED_RULES:
        raise PolicyError("policy must explicitly define all supported rule types")
    window = data.get("calling_window", {})
    start, end = _minute(window.get("start"), "calling_window.start"), _minute(window.get("end"), "calling_window.end")
    if start >= end:
        raise PolicyError("calling window must be non-empty and within one day")
    try:
        tolerance = Decimal(str(data["amount_tolerance"]))
        low_confidence = float(data["low_asr_confidence"])
    except (KeyError, InvalidOperation, TypeError, ValueError) as exc:
        raise PolicyError("amount_tolerance and low_asr_confidence must be numeric") from exc
    if not tolerance.is_finite() or tolerance < 0 or not 0 <= low_confidence <= 1:
        raise PolicyError("tolerances must be finite and non-negative; confidence must be in [0, 1]")
    attempts, connected = data.get("max_attempts_24h"), data.get("max_connected_24h")
    if (not isinstance(attempts, int) or isinstance(attempts, bool) or attempts < 1
            or not isinstance(connected, int) or isinstance(connected, bool) or connected < 1):
        raise PolicyError("frequency limits must be positive integers")
    trusted_sources = data.get("trusted_verification_sources")
    contact_sources = data.get("trusted_contact_sources")
    consent_sources = data.get("trusted_consent_sources")
    for name, values in (("trusted_verification_sources", trusted_sources), ("trusted_contact_sources", contact_sources), ("trusted_consent_sources", consent_sources)):
        if not isinstance(values, list) or not values or any(not isinstance(x, str) or not x for x in values):
            raise PolicyError(f"{name} must be a non-empty array of names")
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()
    return Policy(version, digest, start, end, attempts, connected,
                  low_confidence, tolerance, tuple(trusted_sources), tuple(contact_sources), tuple(consent_sources), tuple(parsed))
