"""Conservative pure-Python L2: high-risk near matches only route to review."""
from __future__ import annotations

from .models import CallRecord
from .textnorm import fuzzy_phrase, normalize_text, edit_distance

L2_RISK_PHRASES = (
    "we will have you arrested", "officers will visit your home",
    "read out your 12 digit unique id", "never contact me again",
)


def uncertain_risk_reasons(call: CallRecord) -> list[str]:
    reasons = []
    for turn in call.transcript:
        if turn.speaker not in {"AGENT", "CUSTOMER"}:
            continue
        normalized = normalize_text(turn.text)
        near_miss = any(edit_distance(token, "arrested", 2) <= 2 for token in normalized.split())
        for phrase in L2_RISK_PHRASES:
            if fuzzy_phrase(turn.text, phrase, max_distance=1) or near_miss:
                # Exact phrase is handled by L1. L2 only records uncertainty.
                if normalize_text(phrase) not in normalize_text(turn.text):
                    reasons.append(f"L2: near-match to high-risk phrase at transcript turn {turn.idx}")
                    break
    return reasons
