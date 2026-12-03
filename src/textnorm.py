"""Unicode normalization and conservative typo matching helpers."""
from __future__ import annotations

import re
import unicodedata


def normalize_text(value: str) -> str:
    value = unicodedata.normalize("NFKC", value).casefold()
    value = re.sub(r"(.)\1{2,}", lambda match: match.group(1) * 2 if match.group(1).isalpha() else match.group(0), value)
    return " ".join(value.split())


def edit_distance(left: str, right: str, limit: int = 2) -> int:
    """Bounded Levenshtein distance; returns limit+1 when too far away."""
    if abs(len(left) - len(right)) > limit:
        return limit + 1
    previous = list(range(len(right) + 1))
    for i, a in enumerate(left, 1):
        current = [i]
        for j, b in enumerate(right, 1):
            current.append(min(current[-1] + 1, previous[j] + 1,
                               previous[j - 1] + (a != b)))
        if min(current) > limit:
            return limit + 1
        previous = current
    return previous[-1]


def fuzzy_phrase(text: str, phrase: str, max_distance: int = 1) -> bool:
    words = re.findall(r"\w+", normalize_text(text), flags=re.UNICODE)
    target = re.findall(r"\w+", normalize_text(phrase), flags=re.UNICODE)
    if not target or len(words) < len(target):
        return False
    for i in range(len(words) - len(target) + 1):
        window = words[i:i + len(target)]
        if sum(edit_distance(a, b, max_distance) for a, b in zip(window, target)) <= max_distance:
            return True
    return False
