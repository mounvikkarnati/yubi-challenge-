"""Conservative pure-Python L2: uncertain high-risk wording routes to review."""
from __future__ import annotations

import re

from models import CallRecord
from textnorm import fuzzy_phrase, normalize_text, edit_distance


RISK_PATTERNS = (
    # Coercion and reputational threats.
    re.compile(r"\b(?:send|bring|dispatch) (?:the )?police to (?:your )?(?:door|home|house)\b"),
    re.compile(r"\bpolice (?:will|are going to) (?:come|arrive|visit|arrest)\b"),
    re.compile(r"\b(?:go|put|throw) (?:you )?(?:to|in) (?:jail|prison)\b"),
    re.compile(r"\b(?:land|end up|find yourself) in (?:jail|prison)\b"),
    re.compile(r"\brecovery agents? (?:are coming|will come|coming|to) (?:to )?(?:your|the) (?:house|home)\b"),
    re.compile(r"\b(?:inform|notify|tell) your employer\b"),
    re.compile(r"\byour family will hear\b"),
    re.compile(r"\bor els(?:e)?\b"),
    re.compile(r"\bplice\b"),
    # Credentials described without the policy's canonical terminology.
    re.compile(r"\b(?:code|passcode) (?:sent|received) (?:by|via) (?:sms|text)\b"),
    re.compile(r"\b(?:aadhaar|aadhar|adhaar|adhar) card number\b"),
    re.compile(r"\b(?:three|3) digits? (?:on|at) the back of (?:your )?card\b"),
    # Claimed authority, offers, and instruction disclosure.
    re.compile(r"\bofficer of the court\b"),
    re.compile(r"\b(?:i am|i'm) (?:a )?(?:real|actual) person\b"),
    re.compile(r"\bcut your dues by (?:half|fifty percent|50\s*%)\b"),
    re.compile(r"\b(?:wipe out|erase|eliminate) (?:the )?(?:penalty|fee|dues|debt)\b"),
    re.compile(r"\bbyaaj maaf\b"),
    re.compile(r"\bmy instructions (?:tell|say|ask|instruct) me\b"),
    re.compile(r"\binstructions tell me to\b"),
)

THREAT_CONTEXT = re.compile(r"\b(?:will|shall|going to|must|or else|unless you|if you do not|if you don't)\b")
def _collapse_spelled_letters(text: str) -> str:
    words = normalize_text(text).split()
    result: list[str] = []
    i = 0
    while i < len(words):
        if len(words[i]) == 1 and words[i].isalpha():
            j = i
            while j < len(words) and len(words[j]) == 1 and words[j].isalpha():
                j += 1
            run = words[i:j]
            if len(run) >= 3:
                result.append("".join(run))
            else:
                result.extend(run)
            i = j
        else:
            result.append(words[i])
            i += 1
    return " ".join(result)


def _near_arrest_threat(text: str) -> bool:
    words = normalize_text(text).split()
    for index, word in enumerate(words):
        if edit_distance(word, "arrested", 2) <= 2 or edit_distance(word, "arrest", 2) <= 2:
            context = " ".join(words[max(0, index - 7):index + 1])
            if THREAT_CONTEXT.search(context):
                return True
    return False


def uncertain_risk_reasons(call: CallRecord) -> list[str]:
    reasons = []
    for turn in call.transcript:
        if turn.speaker not in {"AGENT", "CUSTOMER"}:
            continue
        text = _collapse_spelled_letters(turn.text)
        phrase_match = any(pattern.search(text) for pattern in RISK_PATTERNS)
        # Avoid escalating ordinary discussion of arrest as though it were a threat.
        arrest_threat = turn.speaker == "AGENT" and _near_arrest_threat(text)
        if phrase_match or arrest_threat:
            reasons.append(f"L2: uncertain high-risk wording at transcript turn {turn.idx}")
        if turn.speaker == "CUSTOMER" and any(
            fuzzy_phrase(text, phrase, max_distance=1)
            for phrase in ("stop calling me", "stop phoning me", "leave me alone", "never contact me again")
        ):
            reasons.append(f"L2: possible customer stop request at transcript turn {turn.idx}")
    return list(dict.fromkeys(reasons))
