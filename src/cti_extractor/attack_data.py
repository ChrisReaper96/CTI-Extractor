"""Build and load the compact MITRE ATT&CK lookup used for offline matching.

The full enterprise-attack STIX bundle (~40 MB) is downloaded once by
`cti-extract update-data` and reduced to techniques, groups and software.
"""

from __future__ import annotations

import json
import urllib.request
from datetime import date
from functools import lru_cache
from importlib import resources
from pathlib import Path

ATTACK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
TLD_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
DATA_DIR = Path(__file__).parent / "data"


def _attack_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _active(obj: dict) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def build_compact(bundle: dict) -> dict:
    """Reduce a STIX 2.x ATT&CK bundle to the fields the matchers need."""
    techniques: dict[str, dict] = {}
    groups: list[dict] = []
    software: list[dict] = []
    objects = bundle.get("objects", [])

    # Old technique IDs MITRE revoked in favour of a new one (e.g. T1562.001 -> T1685).
    # Older reports still cite the old IDs, so we keep a map instead of dropping them.
    patterns = [o for o in objects if o.get("type") == "attack-pattern" and o.get("id")]
    stix_to_attack = {o["id"]: _attack_id(o) for o in patterns}
    active_stix = {o["id"] for o in patterns if _active(o)}
    replaced = {}
    for rel in objects:
        if rel.get("type") == "relationship" and rel.get("relationship_type") == "revoked-by":
            old, new = stix_to_attack.get(rel.get("source_ref")), stix_to_attack.get(rel.get("target_ref"))
            if old and new and old != new and rel.get("target_ref") in active_stix:
                replaced[old] = new
    # The GitHub bundle has no collection object with a release number, so record
    # the newest modification date as "data as of".
    data_as_of = max((o.get("modified", "") for o in objects), default="")[:10] or None

    for obj in objects:
        kind = obj.get("type")
        if not _active(obj):
            continue
        attack_id = _attack_id(obj)
        if not attack_id:
            continue

        if kind == "attack-pattern":
            techniques[attack_id] = {
                "name": obj["name"],
                "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])],
            }
        elif kind == "intrusion-set":
            groups.append({"id": attack_id, "name": obj["name"], "aliases": obj.get("aliases", [])})
        elif kind in ("malware", "tool"):
            software.append({
                "id": attack_id,
                "name": obj["name"],
                "type": kind,
                "aliases": obj.get("x_mitre_aliases", []),
            })

    replaced = {old: new for old, new in replaced.items() if old not in techniques}
    return {
        "built": date.today().isoformat(),
        "data_as_of": data_as_of,
        "replaced": dict(sorted(replaced.items())),
        "techniques": dict(sorted(techniques.items())),
        "groups": sorted(groups, key=lambda g: g["id"]),
        "software": sorted(software, key=lambda s: s["id"]),
    }


def update_data(dest: Path = DATA_DIR) -> dict:
    """Download ATT&CK + IANA TLD list and write the compact data files."""
    dest.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(ATTACK_URL, timeout=120) as resp:
        compact = build_compact(json.load(resp))
    (dest / "attack.json").write_text(json.dumps(compact, indent=1), encoding="utf-8")

    with urllib.request.urlopen(TLD_URL, timeout=30) as resp:
        (dest / "tlds.txt").write_text(resp.read().decode("ascii"), encoding="utf-8")

    load_attack.cache_clear()
    return {
        "built": compact["built"],
        "data_as_of": compact["data_as_of"],
        "replaced_ids": len(compact["replaced"]),
        "techniques": len(compact["techniques"]),
        "groups": len(compact["groups"]),
        "software": len(compact["software"]),
    }


@lru_cache(maxsize=1)
def load_attack() -> dict:
    path = resources.files("cti_extractor").joinpath("data/attack.json")
    if not path.is_file():
        raise FileNotFoundError("ATT&CK data missing. Run: cti-extract update-data")
    return json.loads(path.read_text(encoding="utf-8"))
