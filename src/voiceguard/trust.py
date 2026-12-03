"""HMAC verification for privileged upstream call context."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import os
import secrets

from .models import canonical_json

TRUSTED_FIELDS = ("dnc", "contact_attempts_24h", "connected_calls_24h",
                  "contact_context_trusted", "contact_context_source",
                  "recording_consent", "consent_source", "loan_ground_truth",
                  "authorized_offers", "verification_events")


def sign_context(raw: dict, key: bytes, *, issued_at: str | None = None, nonce: str | None = None, key_id: str | None = None) -> dict:
    """Return an envelope over identity and all privileged fields (producer helper)."""
    issued_at = issued_at or datetime.now(timezone.utc).isoformat()
    nonce = nonce or secrets.token_urlsafe(24)
    key_id = key_id or os.environ.get("VOICEGUARD_CONTEXT_KEY_ID", "env")
    body = {"tenant_id": raw.get("tenant_id"), "call_id": raw.get("call_id"),
            "event_id": raw.get("event_id"), "issued_at": issued_at, "nonce": nonce, "key_id": key_id,
            "context": {name: raw.get(name) for name in TRUSTED_FIELDS}}
    signature = hmac.new(key, canonical_json(body).encode(), hashlib.sha256).hexdigest()
    return {"issued_at": issued_at, "nonce": nonce, "key_id": key_id, "signature": signature}


def verify_context(raw: dict, key: bytes | None = None) -> tuple[bool, str | None]:
    present = any(name in raw for name in TRUSTED_FIELDS)
    envelope = raw.get("context_envelope")
    if not present and envelope is None:
        return True, None
    if key is None:
        configured = os.environ.get("VOICEGUARD_CONTEXT_HMAC_KEY", "")
        try:
            key = bytes.fromhex(configured)
        except ValueError:
            key = configured.encode()
    if len(key) < 32:
        return False, "trusted context signing key is missing or shorter than 32 bytes"
    if not isinstance(envelope, dict):
        return False, "privileged context is missing its HMAC envelope"
    issued_at, nonce, signature = envelope.get("issued_at"), envelope.get("nonce"), envelope.get("signature")
    key_id = envelope.get("key_id")
    expected_key_id = os.environ.get("VOICEGUARD_CONTEXT_KEY_ID", "env")
    if not all(isinstance(value, str) and value for value in (issued_at, nonce, signature, key_id)):
        return False, "trusted context envelope is incomplete"
    if key_id != expected_key_id:
        return False, "trusted context key identifier is not configured"
    try:
        timestamp = datetime.fromisoformat(issued_at.replace("Z", "+00:00"))
        age = abs((datetime.now(timezone.utc) - timestamp).total_seconds())
    except ValueError:
        return False, "trusted context timestamp is invalid"
    if timestamp.tzinfo is None or age > 300:
        return False, "trusted context envelope is expired or from the future"
    expected = sign_context(raw, key, issued_at=issued_at, nonce=nonce, key_id=key_id)["signature"]
    if not hmac.compare_digest(expected, signature):
        return False, "trusted context HMAC verification failed"
    return True, None


def nonce_fingerprint(raw: dict) -> str | None:
    """Return a one-way nonce identifier for persistence, never the nonce itself."""
    envelope = raw.get("context_envelope")
    nonce = envelope.get("nonce") if isinstance(envelope, dict) else None
    if not isinstance(nonce, str) or not nonce:
        return None
    return hashlib.sha256(nonce.encode("utf-8")).hexdigest()
