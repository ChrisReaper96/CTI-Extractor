"""Score an extraction Report against a STIX 2.1 bundle used as ground truth.

CISA publishes a machine-readable STIX bundle with many advisories. Its indicator
patterns, vulnerability objects and attack-pattern objects tell us which IOCs, CVEs
and ATT&CK techniques the analysts themselves consider part of the advisory.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

from cti_extractor.ioc import refang
from cti_extractor.models import Report
from cti_extractor.attack_data import load_attack

# STIX pattern object path -> our indicator type.
_PATTERN_TYPES = {
    "file:hashes.md5": "md5",
    "file:hashes.'md5'": "md5",
    "file:hashes.'sha-1'": "sha1",
    "file:hashes.'sha-256'": "sha256",
    "file:hashes.'sha-512'": "sha512",
    "ipv4-addr:value": "ipv4",
    "ipv6-addr:value": "ipv6",
    "domain-name:value": "domain",
    "url:value": "url",
    "email-addr:value": "email",
}
_COMPARISON = re.compile(r"([a-z0-9-]+:[\w.'\-]+)\s*=\s*'((?:[^'\\]|\\.)*)'", re.I)
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

# Indicator types the evaluation scores (ground truth rarely contains the others).
SCORED_TYPES = ["md5", "sha1", "sha256", "sha512", "ipv4", "ipv6", "domain", "url", "email", "cve", "technique"]


def _normalise(kind: str, value: str) -> str:
    value = value.strip()
    if kind == "cve":
        return value.upper()
    if kind == "technique":
        # Ground truth may use revoked IDs (T1562.001); compare on the current one.
        return _replaced().get(value.upper(), value.upper())
    if kind == "url":
        return value.rstrip("/")
    return value.lower()


_IOC_TYPES = ["md5", "sha1", "sha256", "sha512", "ipv4", "ipv6", "domain", "url", "email"]


def load_ground_truth(path: str | Path) -> dict[str, set[str]]:
    """Return {type: {values}} from a STIX 2.x bundle.

    A type is present as a key when the bundle is authoritative for it:
      - all IOC types, if the bundle has any indicator (it is the advisory's IOC list,
        so e.g. a domain we report that is not in it counts as a false positive);
      - "cve" only if it has vulnerability objects;
      - "technique" only if it has attack-pattern objects.
    """
    bundle = json.loads(Path(path).read_text(encoding="utf-8"))
    truth: dict[str, set[str]] = defaultdict(set)
    objects = bundle.get("objects", [])
    if any(o.get("type") == "indicator" for o in objects):
        for kind in _IOC_TYPES:
            truth[kind]  # touch: authoritative even if empty
    for obj in objects:
        otype = obj.get("type")
        if otype == "indicator" and obj.get("pattern_type", "stix") == "stix":
            for path_expr, value in _COMPARISON.findall(obj.get("pattern", "")):
                kind = _PATTERN_TYPES.get(path_expr.lower())
                if kind == "url" and "://" not in value:
                    kind = "domain"  # CISA files bare hostnames under url:value
                if kind:
                    truth[kind].add(_normalise(kind, value))
        elif otype == "vulnerability":
            for cve in _CVE.findall(obj.get("name", "")):
                truth["cve"].add(_normalise("cve", cve))
        elif otype == "attack-pattern":
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    truth["technique"].add(_normalise("technique", ref["external_id"]))
    return dict(truth)


def report_values(report: Report) -> dict[str, set[str]]:
    """Return {type: {values}} from an extraction Report, in ground-truth form."""
    found: dict[str, set[str]] = defaultdict(set)
    for ioc in report.indicators:
        found[ioc.type].add(_normalise(ioc.type, ioc.value))
    for tech in report.techniques:
        found["technique"].add(_normalise("technique", tech.id))
    return dict(found)


@dataclass
class Score:
    type: str
    true_positives: int
    false_positives: int
    false_negatives: int
    missed: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)
    # Ground-truth values that never appear in the document text (e.g. hashes CISA
    # put only in the STIX file). No text extractor can find these.
    not_in_text: int = 0

    @property
    def precision(self) -> float | None:
        found = self.true_positives + self.false_positives
        return self.true_positives / found if found else None

    @property
    def recall(self) -> float | None:
        expected = self.true_positives + self.false_negatives
        return self.true_positives / expected if expected else None

    @property
    def text_recall(self) -> float | None:
        """Recall over the ground-truth values that actually occur in the text."""
        expected = self.true_positives + self.false_negatives - self.not_in_text
        return self.true_positives / expected if expected else None

    def to_dict(self) -> dict:
        return {**asdict(self), "precision": self.precision, "recall": self.recall,
                "text_recall": self.text_recall}


def _occurs(kind: str, value: str, haystack: str) -> bool:
    if kind == "technique":
        return value.lower() in haystack or any(
            old.lower() in haystack for old, new in _replaced().items() if new == value
        )
    return value.lower() in haystack


def _replaced() -> dict[str, str]:
    return load_attack().get("replaced", {})


def score(report: Report, truth: dict[str, set[str]], text: str | None = None) -> list[Score]:
    """Precision/recall per type, for the types the ground truth is authoritative for
    (see load_ground_truth). Types it says nothing about are not scored."""
    found = report_values(report)
    scores = []
    for kind in SCORED_TYPES:
        if kind not in truth:
            continue
        expected = truth[kind]
        got = found.get(kind, set())
        if not expected and not got:
            continue
        missed = expected - got
        haystack = refang(text).lower() if text is not None else None
        absent = sum(not _occurs(kind, v, haystack) for v in missed) if haystack is not None else 0
        scores.append(
            Score(
                type=kind,
                true_positives=len(got & expected),
                false_positives=len(got - expected),
                false_negatives=len(expected - got),
                missed=sorted(expected - got),
                extra=sorted(got - expected),
                not_in_text=absent,
            )
        )
    return scores
