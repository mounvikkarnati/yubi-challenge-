"""Parsing utilities for common spoken and written Indian currency amounts."""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
import re

AMOUNT_RE = re.compile(
    r"(?:(₹|rs\.?|inr)\s*)?(\d+(?:,\d{2,3})*(?:\.\d+)?)\s*"
    r"(lakh|lac|lakhs|crore|crores|cr|thousand|k)?\s*(rupees?)?\b", re.I)
MULTIPLIER = {"lakh": Decimal(100_000), "lac": Decimal(100_000), "lakhs": Decimal(100_000),
              "crore": Decimal(10_000_000), "crores": Decimal(10_000_000), "cr": Decimal(10_000_000),
              "thousand": Decimal(1_000), "k": Decimal(1_000)}


def parse_indian_amount(token: str, unit: str | None = None) -> Decimal | None:
    try:
        value = Decimal(token.replace(",", ""))
    except InvalidOperation:
        return None
    return value * MULTIPLIER.get((unit or "").lower(), Decimal(1))


def extract_amount_matches(text: str) -> list[tuple[int, int, Decimal]]:
    matches = []
    for match in AMOUNT_RE.finditer(text):
        # Bare years, dates, and counts are not treated as financial terms.
        if not any((match.group(1), match.group(3), match.group(4))):
            continue
        amount = parse_indian_amount(match.group(2), match.group(3))
        if amount is not None:
            matches.append((match.start(), match.end(), amount))
    return matches


def extract_amounts(text: str) -> list[Decimal]:
    return [amount for _, _, amount in extract_amount_matches(text)]
