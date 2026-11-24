"""Threat actor, malware and tool detection using ATT&CK groups/software and their aliases."""

from __future__ import annotations

from collections import Counter, defaultdict
from functools import lru_cache

from cti_extractor.attack_data import load_attack
from cti_extractor.matcher import PhraseMatcher
from cti_extractor.models import Entity

# Aliases too generic to signal anything (shell built-ins, first names, places).
_ALIAS_STOPLIST = {
    "at", "net", "ping", "route", "ftp", "reg", "cmd", "arp", "page", "expand", "wiper",
    "james", "kevin", "denis", "milan", "cuba", "agent", "agenda",
}

# Names that are also ordinary English words: only match when capitalized exactly,
# so "Silence group" matches but "the silence" does not.
_COMMON_WORDS = {
    "Anchor", "Apostle", "Armageddon", "Aurora", "Avenger", "Cannon", "Carbon", "Chaos",
    "Chimera", "Cicada", "Cleaver", "Covenant", "Crimson", "Crutch", "Disco", "Donut",
    "Elfin", "Embargo", "Emissary", "Empire", "Epic", "Equation", "Explosive", "Ferocious",
    "Inception", "Karma", "Krypton", "Leviathan", "Lucifer", "Machete", "Mango", "Mantis",
    "Matryoshka", "Meteor", "Mirage", "Mosquito", "Mythic", "Ninja", "Octopus", "Pandora",
    "Patchwork", "Play", "Pony", "Prestige", "Proton", "Raindrop", "Rattlesnake", "Reaper",
    "Reaver", "Responder", "Rover", "Royal", "Ruler", "Samurai", "Scorpion", "Silence",
    "Snake", "Soldier", "Solar", "Spark", "Strider", "Tick", "Trinity", "Sidewinder",
}

# Short names must also match case exactly ("APT1", "Tor", "RTM").
_CASE_SENSITIVE_MAX_LEN = 5


@lru_cache(maxsize=1)
def _index() -> tuple[PhraseMatcher, dict[str, list[dict]]]:
    data = load_attack()
    by_alias: dict[str, list[dict]] = defaultdict(list)

    records = [{**g, "type": "actor"} for g in data["groups"]] + data["software"]
    spelling: dict[str, str] = {}  # merge aliases differing only in case (Sednit/SEDNIT)
    for rec in records:
        for alias in {rec["name"], *rec.get("aliases", [])}:
            if alias.lower() in _ALIAS_STOPLIST or len(alias) < 3:
                continue
            alias = spelling.setdefault(alias.lower(), alias)
            if rec not in by_alias[alias]:
                by_alias[alias].append(rec)

    case_sensitive = {a for a in by_alias if len(a) <= _CASE_SENSITIVE_MAX_LEN or a in _COMMON_WORDS}
    return PhraseMatcher(set(by_alias), case_sensitive), by_alias


def extract_entities(text: str) -> list[Entity]:
    matcher, by_alias = _index()
    counts: Counter[str] = Counter()
    aliases: dict[str, set[str]] = defaultdict(set)
    records: dict[str, dict] = {}

    for alias, n in matcher.find(text).items():
        for rec in by_alias[alias]:
            counts[rec["id"]] += n
            aliases[rec["id"]].add(alias)
            records[rec["id"]] = rec

    type_rank = {"actor": 0, "malware": 1, "tool": 2}
    entities = [
        Entity(
            type=rec["type"],
            id=rec["id"],
            name=rec["name"],
            count=counts[eid],
            matched_aliases=sorted(aliases[eid]),
        )
        for eid, rec in records.items()
    ]
    entities.sort(key=lambda e: (type_rank[e.type], -e.count, e.name))
    return entities
