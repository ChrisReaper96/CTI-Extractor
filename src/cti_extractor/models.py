"""Result data structures."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class Indicator:
    type: str  # ipv4, ipv6, domain, url, email, md5, sha1, sha256, sha512, cve
    value: str
    count: int = 1
    private: bool = False  # private/reserved IP ranges
    defanged: bool = False  # written defanged at least once (strong "this is an IOC" signal)
    reference: bool = False  # looks like a citation/contact (benign list, or plain in a defanging report)


@dataclass
class Technique:
    id: str
    name: str
    tactics: list[str]
    count: int = 1
    matched_by: list[str] = field(default_factory=list)  # "id" and/or "name"
    legacy_ids: list[str] = field(default_factory=list)  # revoked IDs in the text that map here


@dataclass
class Entity:
    type: str  # actor, malware, tool
    id: str  # ATT&CK ID, e.g. G0016 / S0154
    name: str
    count: int = 1
    matched_aliases: list[str] = field(default_factory=list)


@dataclass
class Report:
    source: str
    indicators: list[Indicator] = field(default_factory=list)
    techniques: list[Technique] = field(default_factory=list)
    entities: list[Entity] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)
