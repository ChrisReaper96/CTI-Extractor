"""Top-level extraction pipeline."""

from __future__ import annotations

from cti_extractor.entities import extract_entities
from cti_extractor.ioc import extract_iocs, refang
from cti_extractor.models import Report
from cti_extractor.ttp import extract_techniques


def extract(
    text: str,
    source: str = "<text>",
    include_private: bool = True,
    match_technique_names: bool = True,
) -> Report:
    """Run every extractor over `text` and return a single Report."""
    clean = refang(text)
    return Report(
        source=source,
        indicators=extract_iocs(clean, include_private=include_private),
        techniques=extract_techniques(clean, match_names=match_technique_names),
        entities=extract_entities(clean),
    )
