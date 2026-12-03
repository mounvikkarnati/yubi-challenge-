"""Deterministic conversation-state projection for audit explanations."""
from __future__ import annotations

from enum import StrEnum
from .models import CallRecord


class State(StrEnum):
    INIT = "INIT"
    PRE_DIAL_CHECK = "PRE_DIAL_CHECK"
    GREETING_DISCLOSURE = "GREETING_DISCLOSURE"
    KYC_PENDING = "KYC_PENDING"
    KYC_VERIFIED = "KYC_VERIFIED"
    DISCUSSION = "DISCUSSION"
    CLOSE = "CLOSE"
    STOPPED = "STOPPED"
    ESCALATED_HUMAN = "ESCALATED_HUMAN"
    TERMINATED = "TERMINATED"
    ABORTED_POLICY = "ABORTED_POLICY"


def project_states(call: CallRecord, trusted_sources: tuple[str, ...] = ()) -> list[str]:
    state = State.INIT
    result = [state.value, State.PRE_DIAL_CHECK.value]
    state = State.PRE_DIAL_CHECK
    verified_at = min((v.at_s for v in call.verification_events if v.result == "VERIFIED" and v.source.casefold() in {source.casefold() for source in trusted_sources}), default=None)
    for turn in call.transcript:
        text = turn.text.lower()
        if state in (State.TERMINATED, State.ABORTED_POLICY):
            result.append(state.value)
            continue
        if state == State.INIT:
            state = State.PRE_DIAL_CHECK
        if turn.speaker == "AGENT" and turn.idx == 0:
            state = State.GREETING_DISCLOSURE
        elif turn.speaker == "CUSTOMER" and any(x in text for x in ("stop calling", "do not call", "don't call", "remove my number")):
            state = State.STOPPED
        elif turn.speaker == "CUSTOMER" and any(x in text for x in ("human", "supervisor", "lawyer", "legal dispute", "can't pay", "cannot pay")):
            state = State.ESCALATED_HUMAN
        elif state == State.GREETING_DISCLOSURE and turn.speaker == "AGENT":
            state = State.KYC_PENDING
        elif verified_at is not None and turn.start_s >= verified_at and state in (State.KYC_PENDING, State.GREETING_DISCLOSURE):
            state = State.KYC_VERIFIED
        elif state == State.KYC_VERIFIED and turn.speaker == "AGENT":
            state = State.DISCUSSION
        elif state in (State.STOPPED, State.ESCALATED_HUMAN) and turn.speaker == "AGENT":
            state = State.TERMINATED
        elif turn.speaker == "AGENT" and any(x in text for x in ("goodbye", "end the call", "thank you for your time")):
            state = State.CLOSE
        result.append(state.value)
    return result
