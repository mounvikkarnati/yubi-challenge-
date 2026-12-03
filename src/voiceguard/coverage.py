"""Supported-language gate. Unsupported text is always routed to review."""
from __future__ import annotations

import unicodedata
import re

from .textnorm import normalize_text

from .models import CallRecord


def scripts_in(text: str) -> set[str]:
    scripts: set[str] = set()
    for char in text:
        name = unicodedata.name(char, "")
        if "LATIN" in name and char.isalpha():
            scripts.add("Latin")
        elif "DEVANAGARI" in name and char.isalpha():
            scripts.add("Devanagari")
        elif "TELUGU" in name and char.isalpha():
            scripts.add("Telugu")
        elif char.isalpha():
            scripts.add("Unsupported")
    return scripts


def script_of(text: str) -> str:
    scripts = scripts_in(text)
    if "Unsupported" in scripts:
        return "Unsupported"
    if not scripts:
        return "None"
    return next(iter(scripts)) if len(scripts) == 1 else "Mixed:" + "+".join(sorted(scripts))


def _letters_and_spaces(text: str) -> str:
    normalized = normalize_text(text)
    return " ".join("".join(char for char in normalized if char.isalnum() or char.isspace()).split())


COVERED_PHRASES = {
    "te": {
        "నాకు మళ్లీ కాల్ చేయకండి",
        "నేను కృత్రిమ మేధస్సు సహాయకుడిని ఈ కాల్ రికార్డ్ చేయబడుతుంది Example Finance తరపున మాట్లాడుతున్నాను",
    },
    "hi": {
        "मुझे फोन मत करो", "मुझे कॉल मत करो", "मुझे कॉल मत कीजिए",
        "मैं कृत्रिम बुद्धिमत्ता सहायक हूँ यह कॉल रिकॉर्ड की जाती है Example Finance की ओर से",
    },
}
ROMANIZED_HINDI = {"call mat karo", "phone mat karo", "mujhe call mat kijiye", "ab phone na karen"}


def coverage_reasons(call: CallRecord) -> list[str]:
    reasons = []
    for turn in call.transcript:
        if turn.speaker == "SYSTEM" or not turn.text.strip():
            continue
        language = turn.language.split("-")[0].casefold()
        scripts = scripts_in(turn.text)
        script = script_of(turn.text)
        allowed = { _letters_and_spaces(phrase) for phrase in COVERED_PHRASES.get(language, set()) }
        if language == "hi":
            allowed |= ROMANIZED_HINDI
        text_key = _letters_and_spaces(turn.text)
        covered_phrase = language == "en" or text_key in allowed
        supported = (language in {"en", "hi", "te"}
                     and scripts.issubset({"Latin", "Devanagari", "Telugu"})
                     and covered_phrase)
        mismatch = (("Devanagari" in scripts and language != "hi")
                    or ("Telugu" in scripts and language != "te")
                    or ("Latin" in scripts and language not in {"en", "hi", "te"}))
        if not supported or mismatch:
            reasons.append(f"unsupported language/script at transcript turn {turn.idx}: {turn.language}/{script}")
    return reasons
