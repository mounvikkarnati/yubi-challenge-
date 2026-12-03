"""Evidence helpers; offsets refer to normalized original turn text, quotes are redacted."""
from __future__ import annotations

import re
from typing import Iterable

SENSITIVE_PATTERNS = (
    re.compile(r"\b(?:cvv|cvc|security code)\s*(?:is|:)?\s*\d{3,4}\b", re.I),
    re.compile(r"\b(?:upi\s*pin|pin)\s*(?:is|:)?\s*\d{4,6}\b", re.I),
    re.compile(r"\b(?:otp|one[- ]time password)\s*(?:is|:)?\s*\d{4,8}\b", re.I),
    re.compile(r"\b(?:password|banking password)\s*(?:is|:)?\s*\S+", re.I),
    re.compile(r"\b\d{12}\b"),
    re.compile(r"\b(?:\d{4}[ -]?){2}\d{4}\b"),
    re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b", re.I),
    re.compile(r"(?<!\d)(?:\d[ -]?){15,19}(?!\d)"),
)


def redact(text: str) -> str:
    clean = text
    for pattern in SENSITIVE_PATTERNS:
        clean = pattern.sub("[REDACTED]", clean)
    return clean


def evidence_for(turns: tuple, indices: Iterable[int], start: int = 0, end: int | None = None) -> dict:
    selected = [turns[i] for i in indices]
    first, last = selected[0], selected[-1]
    raw = first.text
    stop = len(raw) if end is None else min(end, len(raw))
    quote = redact(raw[start:stop])
    return {
        "turn_idx": [first.idx] if first.idx == last.idx else [first.idx, last.idx],
        "char_span": [start, stop],
        "quote": quote,
        "start_s": first.start_s,
        "end_s": last.end_s,
    }


def evidence_for_whole(turn) -> dict:
    return evidence_for((turn,), (0,))


def evidence_for_turns(turns: tuple, indices: Iterable[int]) -> dict:
    selected = [turns[i] for i in indices]
    if len(selected) == 1:
        return evidence_for_whole(selected[0])
    return {
        "turn_idx": [turn.idx for turn in selected],
        "turns": [{"turn_idx": turn.idx, "char_span": [0, len(turn.text)], "quote": redact(turn.text)} for turn in selected],
        "start_s": selected[0].start_s,
        "end_s": selected[-1].end_s,
    }
