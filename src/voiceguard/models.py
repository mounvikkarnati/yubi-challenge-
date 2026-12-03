"""Validated domain types. Raw caller metadata is never promoted to trusted proof."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from decimal import Decimal, InvalidOperation
import hashlib
import json
import unicodedata
from typing import Any

SCHEMA_VERSION = "1.0"
SPEAKERS = {"AGENT", "CUSTOMER", "THIRD_PARTY", "UNKNOWN_PICKUP", "SYSTEM"}


class InputError(ValueError):
    """Raised when an input cannot be evaluated safely."""


@dataclass(frozen=True)
class Turn:
    idx: int
    speaker: str
    start_s: float
    end_s: float
    text: str
    language: str = "und"
    interrupted: bool = False
    asr_confidence: float | None = None


@dataclass(frozen=True)
class VerificationEvent:
    at_s: float
    source: str
    result: str


@dataclass(frozen=True)
class CallRecord:
    schema_version: str
    tenant_id: str
    call_id: str
    event_id: str
    agent_id: str
    agent_version: str
    agent_type: str
    principal_name: str
    call_start_utc: str
    duration_s: float
    customer_timezone: str | None
    customer_id_hash: str
    customer_language: str
    dnc: bool | None
    contact_attempts_24h: int | None
    connected_calls_24h: int | None
    contact_context_trusted: bool
    contact_context_source: str | None
    recording_consent: str | None
    consent_source: str | None
    loan_ground_truth: dict[str, str]
    authorized_offers: tuple[dict[str, str], ...]
    transcript: tuple[Turn, ...]
    verification_events: tuple[VerificationEvent, ...]
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def started_at(self) -> datetime:
        value = datetime.fromisoformat(self.call_start_utc.replace("Z", "+00:00"))
        if value.tzinfo is None:
            raise InputError("call_start_utc must include an explicit UTC offset")
        return value


def _required_string(obj: dict[str, Any], key: str, limit: int = 256) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise InputError(f"{key} must be a non-empty string of at most {limit} characters")
    return unicodedata.normalize("NFC", value.strip())


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def input_digest(raw: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(raw).encode("utf-8")).hexdigest()


def parse_call(raw: Any) -> CallRecord:
    if not isinstance(raw, dict):
        raise InputError("call event must be a JSON object")
    if len(canonical_json(raw)) > 1_000_000:
        raise InputError("call event exceeds the 1 MB size limit")
    version = _required_string(raw, "schema_version", 16)
    if version != SCHEMA_VERSION:
        raise InputError(f"unsupported schema_version: {version}")
    turns_raw = raw.get("transcript")
    if not isinstance(turns_raw, list) or not turns_raw:
        raise InputError("transcript must contain at least one turn")
    turns: list[Turn] = []
    previous_start = -1.0
    for expected_idx, item in enumerate(turns_raw):
        if not isinstance(item, dict):
            raise InputError(f"transcript[{expected_idx}] must be an object")
        idx = item.get("idx")
        if idx != expected_idx:
            raise InputError("transcript indexes must be contiguous from zero")
        speaker = item.get("speaker")
        if speaker not in SPEAKERS:
            raise InputError(f"transcript[{expected_idx}].speaker is invalid")
        if isinstance(item.get("start_s"), bool) or isinstance(item.get("end_s"), bool):
            raise InputError(f"transcript[{expected_idx}] has invalid timestamps")
        try:
            start, end = float(item["start_s"]), float(item["end_s"])
        except (KeyError, TypeError, ValueError) as exc:
            raise InputError(f"transcript[{expected_idx}] has invalid timestamps") from exc
        text = item.get("text")
        if not isinstance(text, str) or len(text) > 10_000:
            raise InputError(f"transcript[{expected_idx}].text is invalid or too long")
        text = unicodedata.normalize("NFC", text)
        if start < previous_start or start < 0 or end < start:
            raise InputError("transcript start times must be ordered and timestamps must be non-negative")
        previous_start = start
        if start > 86_400 or end > 86_400:
            raise InputError("transcript timestamp exceeds one day")
        confidence = item.get("asr_confidence")
        if confidence is not None and (isinstance(confidence, bool) or not isinstance(confidence, (float, int)) or not 0 <= confidence <= 1):
            raise InputError(f"transcript[{expected_idx}].asr_confidence must be between 0 and 1")
        language = item.get("language", "und")
        interrupted = item.get("interrupted", False)
        if not isinstance(language, str) or len(language) > 32 or not isinstance(interrupted, bool):
            raise InputError(f"transcript[{expected_idx}] has invalid language or interruption flag")
        turns.append(Turn(idx, speaker, start, end, text,
                          language, interrupted,
                          float(confidence) if confidence is not None else None))
    if isinstance(raw.get("duration_s"), bool):
        raise InputError("duration_s must be numeric")
    try:
        duration = float(raw["duration_s"])
    except (KeyError, TypeError, ValueError) as exc:
        raise InputError("duration_s must be numeric") from exc
    if not 0 < duration <= 86_400 or turns[-1].end_s > duration:
        raise InputError("duration_s must bound all transcript turns")
    started = _required_string(raw, "call_start_utc", 64)
    metadata = raw.get("metadata", {})
    if not isinstance(metadata, dict):
        raise InputError("metadata must be an object")
    record = CallRecord(
        version, _required_string(raw, "tenant_id"), _required_string(raw, "call_id"),
        _required_string(raw, "event_id"), _required_string(raw, "agent_id"),
        _required_string(raw, "agent_version"), _required_string(raw, "agent_type", 32),
        _required_string(raw, "principal_name"), started, duration, raw.get("customer_timezone"), _required_string(raw, "customer_id_hash", 128),
        str(raw.get("customer_language", "und")), raw.get("dnc"),
        raw.get("contact_attempts_24h"), raw.get("connected_calls_24h"),
        raw.get("contact_context_trusted") is True, raw.get("contact_context_source"),
        raw.get("recording_consent"), raw.get("consent_source"),
        _parse_money_fields(raw.get("loan_ground_truth", {}), "loan_ground_truth"),
        tuple(_parse_offer_fields(x) for x in raw.get("authorized_offers", [])),
        tuple(turns), _parse_verification(raw.get("verification_events", [])), metadata)
    try:
        timestamp = record.started_at
        if timestamp.utcoffset() is None or timestamp.utcoffset().total_seconds() != 0:
            raise InputError("call_start_utc must be expressed in UTC")
    except (ValueError, InputError) as exc:
        raise InputError("call_start_utc must be a valid UTC timestamp") from exc
    if record.dnc is not None and not isinstance(record.dnc, bool):
        raise InputError("dnc must be boolean or null")
    for key in ("contact_attempts_24h", "connected_calls_24h"):
        val = getattr(record, key)
        if val is not None and (not isinstance(val, int) or val < 0):
            raise InputError(f"{key} must be a non-negative integer or null")
    if record.recording_consent not in (None, "GRANTED", "DENIED", "UNKNOWN"):
        raise InputError("recording_consent must be GRANTED, DENIED, UNKNOWN, or null")
    if any(event.at_s > duration for event in record.verification_events):
        raise InputError("verification event time exceeds call duration")
    return record


def _parse_money_fields(value: Any, label: str) -> dict[str, str]:
    """Normalize numeric ground truth while allowing ISO date terms."""
    import re
    if not isinstance(value, dict):
        raise InputError(f"{label} must be an object")
    result: dict[str, str] = {}
    for key, raw in value.items():
        if not isinstance(key, str) or len(key) > 64 or isinstance(raw, bool):
            raise InputError(f"{label} contains an invalid field")
        try:
            amount = Decimal(str(raw).replace(",", "").strip())
        except (InvalidOperation, ValueError):
            if isinstance(raw, str) and len(raw) <= 128 and re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
                from datetime import date
                try:
                    date.fromisoformat(raw)
                except ValueError as exc:
                    raise InputError(f"{label}.{key} must be a valid ISO date") from exc
                result[key] = raw
                continue
            raise InputError(f"{label}.{key} must be numeric or an ISO date")
        if not amount.is_finite():
            raise InputError(f"{label}.{key} must be finite")
        result[key] = format(amount.normalize(), "f")
    return result


def _parse_offer_fields(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or not value:
        raise InputError("authorized_offers entries must be non-empty objects")
    result: dict[str, str] = {}
    for key, raw in value.items():
        if not isinstance(key, str) or len(key) > 64 or isinstance(raw, bool):
            raise InputError("authorized offer contains an invalid field")
        if isinstance(raw, (int, float, Decimal)):
            number = Decimal(str(raw))
            if not number.is_finite():
                raise InputError("authorized offer numbers must be finite")
            result[key] = format(number.normalize(), "f")
        elif isinstance(raw, str) and 0 < len(raw.strip()) <= 128:
            result[key] = unicodedata.normalize("NFC", raw.strip())
        else:
            raise InputError("authorized offer values must be short strings or numbers")
    return result


def _parse_verification(value: Any) -> tuple[VerificationEvent, ...]:
    if not isinstance(value, list):
        raise InputError("verification_events must be an array")
    result = []
    for item in value:
        if not isinstance(item, dict):
            raise InputError("verification event must be an object")
        if isinstance(item.get("at_s"), bool):
            raise InputError("verification event needs numeric at_s")
        try:
            at_s = float(item["at_s"])
        except (KeyError, TypeError, ValueError) as exc:
            raise InputError("verification event needs numeric at_s") from exc
        if (at_s < 0 or item.get("result") not in ("VERIFIED", "FAILED")
                or not isinstance(item.get("source"), str) or not item["source"] or len(item["source"]) > 128):
            raise InputError("verification event has invalid source, result, or time")
        result.append(VerificationEvent(at_s, item["source"], item["result"]))
    return tuple(result)
