"""Whole-phrase dictionary matching shared by the TTP and entity extractors."""

from __future__ import annotations

import re
from collections import Counter


class PhraseMatcher:
    """Find whole-word occurrences of many phrases in one regex pass.

    Phrases in `case_sensitive` must match exactly (used for short names such
    as "Net" or "PUNCHBUGGY" that would otherwise hit ordinary words).
    """

    def __init__(self, phrases: set[str], case_sensitive: set[str] | None = None):
        case_sensitive = case_sensitive or set()
        self._ci = self._compile(phrases - case_sensitive, re.IGNORECASE)
        self._cs = self._compile(case_sensitive, 0)
        self._canonical = {p.lower(): p for p in phrases}

    @staticmethod
    def _compile(phrases: set[str], flags: int) -> re.Pattern[str] | None:
        if not phrases:
            return None
        # Longest first so "Cobalt Strike Beacon" wins over "Cobalt Strike".
        alternation = "|".join(re.escape(p) for p in sorted(phrases, key=len, reverse=True))
        return re.compile(rf"(?<![\w-])(?:{alternation})(?![\w-])", flags)

    def find(self, text: str) -> Counter[str]:
        """Return a Counter of matched phrases in their canonical spelling."""
        hits: Counter[str] = Counter()
        for pattern in (self._ci, self._cs):
            if pattern:
                for m in pattern.finditer(text):
                    hits[self._canonical[m.group().lower()]] += 1
        return hits
