"""Turn an extraction Report into a STIX 2.1 bundle.

IDs are deterministic (uuid5), so exporting the same advisory twice gives the same
objects: re-runs and re-imports into a CTI platform do not create duplicates.
No third-party STIX library is needed; the output is plain JSON.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from cti_extractor.models import Report

# Fixed namespace for this project's uuid5 IDs. Never change it: every ID depends on it.
_NAMESPACE = uuid.UUID("6f1c5c0e-2b8a-5d1e-9a43-000000000c71")

PRODUCER_NAME = "CTI-Extractor"

_HASH_KEYS = {"md5": "MD5", "sha1": "'SHA-1'", "sha256": "'SHA-256'", "sha512": "'SHA-512'"}
_PATTERN_PATHS = {
    "ipv4": "ipv4-addr:value",
    "ipv6": "ipv6-addr:value",
    "domain": "domain-name:value",
    "url": "url:value",
    "email": "email-addr:value",
}
_SOFTWARE_TYPES = {"actor": "intrusion-set", "malware": "malware", "tool": "tool"}


def stix_id(kind: str, *key: str) -> str:
    return f"{kind}--{uuid.uuid5(_NAMESPACE, '|'.join((kind, *key)))}"


def _timestamp(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _quote(value: str) -> str:
    """Escape a value for a STIX pattern string literal."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def indicator_pattern(kind: str, value: str) -> str | None:
    if kind in _HASH_KEYS:
        return f"[file:hashes.{_HASH_KEYS[kind]} = '{_quote(value)}']"
    if kind in _PATTERN_PATHS:
        return f"[{_PATTERN_PATHS[kind]} = '{_quote(value)}']"
    return None


def to_stix_bundle(
    report: Report,
    advisory_id: str,
    title: str,
    published: datetime,
    url: str | None = None,
    version: int = 1,
) -> dict:
    """STIX 2.1 bundle: report, indicators, vulnerabilities, attack-patterns,
    intrusion-sets/malware/tools, and inferred `uses` relationships."""
    ts = _timestamp(published)
    identity = {
        "type": "identity", "spec_version": "2.1", "id": stix_id("identity", PRODUCER_NAME),
        "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
        "name": PRODUCER_NAME, "identity_class": "system",
    }
    common = {"spec_version": "2.1", "created": ts, "modified": ts, "created_by_ref": identity["id"]}
    objects: list[dict] = []

    for ioc in report.indicators:
        if ioc.private:
            continue  # internal addresses are victim infrastructure, not shareable IOCs
        if ioc.type == "cve":
            objects.append({
                **common, "type": "vulnerability", "id": stix_id("vulnerability", ioc.value),
                "name": ioc.value,
                "external_references": [{"source_name": "cve", "external_id": ioc.value}],
            })
            continue
        pattern = indicator_pattern(ioc.type, ioc.value)
        if pattern:
            objects.append({
                **common, "type": "indicator", "id": stix_id("indicator", ioc.type, ioc.value),
                "name": ioc.value, "pattern": pattern, "pattern_type": "stix", "valid_from": ts,
                "indicator_types": ["malicious-activity"],
            })

    for tech in report.techniques:
        objects.append({
            **common, "type": "attack-pattern", "id": stix_id("attack-pattern", tech.id),
            "name": tech.name,
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": t} for t in tech.tactics],
            "external_references": [{
                "source_name": "mitre-attack", "external_id": tech.id,
                "url": f"https://attack.mitre.org/techniques/{tech.id.replace('.', '/')}/",
            }],
        })

    entity_ids = {}
    for ent in report.entities:
        kind = _SOFTWARE_TYPES[ent.type]
        obj = {
            **common, "type": kind, "id": stix_id(kind, ent.id), "name": ent.name,
            "aliases": [a for a in ent.matched_aliases if a != ent.name] or None,
            "external_references": [{"source_name": "mitre-attack", "external_id": ent.id}],
        }
        if kind == "malware":
            obj["is_family"] = True
        objects.append({k: v for k, v in obj.items() if v is not None})
        entity_ids[ent.id] = obj["id"]

    # Relationships: only from the most-mentioned actor, because advisories also name
    # other groups in passing ("similar to Conti"). Marked as inferred.
    actors = [e for e in report.entities if e.type == "actor"]
    if actors:
        primary = max(actors, key=lambda e: e.count)
        targets = [stix_id("attack-pattern", t.id) for t in report.techniques]
        targets += [entity_ids[e.id] for e in report.entities if e.type != "actor"]
        for target in targets:
            objects.append({
                **common, "type": "relationship",
                "id": stix_id("relationship", advisory_id, entity_ids[primary.id], target),
                "relationship_type": "uses", "source_ref": entity_ids[primary.id], "target_ref": target,
                "description": f"Inferred by {PRODUCER_NAME}: co-occurrence in {advisory_id}.",
            })

    report_obj = {
        **common, "type": "report", "id": stix_id("report", advisory_id),
        "name": f"{advisory_id}: {title}", "published": ts, "report_types": ["threat-report"],
        "object_refs": [o["id"] for o in objects] or [identity["id"]],
        "labels": [f"version:{version}"],
    }
    if url:
        report_obj["external_references"] = [{"source_name": "cisa", "external_id": advisory_id, "url": url}]

    return {
        "type": "bundle",
        "id": stix_id("bundle", advisory_id, str(version)),
        "objects": [identity, report_obj, *objects],
    }
