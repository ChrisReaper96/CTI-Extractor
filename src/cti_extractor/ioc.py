"""Indicator-of-compromise extraction with defang/refang support."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from functools import lru_cache
from importlib import resources
from urllib.parse import urlsplit

from cti_extractor.models import Indicator

# --- Refanging ---------------------------------------------------------------

_REFANG_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bhxxp(s?)(?=\[?:)", re.I), r"http\1"),
    (re.compile(r"\bfxp(s?)(?=\[?:)", re.I), r"ftp\1"),
    (re.compile(r"\[:\]//|\[://\]|\[:/\]/"), "://"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[/\]"), "/"),
    (re.compile(r"\s*[\[({]\s*(?:\.|dot)\s*[\])}]\s*", re.I), "."),
    (re.compile(r"\s*[\[({]\s*(?:@|at)\s*[\])}]\s*", re.I), "@"),
]


def refang(text: str) -> str:
    """Turn defanged indicators (hxxp, [.], [at], ...) back into their real form."""
    for pattern, repl in _REFANG_RULES:
        text = pattern.sub(repl, text)
    return text


# --- Patterns ----------------------------------------------------------------

_URL = re.compile(r"\b(?:https?|ftps?)://[^\s<>\"'`]+", re.I)
_IPV4 = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\.?\d)"
)
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}\b")
# A label may start with "_" (DNS service labels such as _msdcs, _ldap._tcp).
_DOMAIN = re.compile(r"\b(?:_?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\b")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_HASHES = {
    "sha512": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{128}(?![0-9A-Fa-f])"),
    "sha256": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])"),
    "sha1": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])"),
    "md5": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}(?![0-9A-Fa-f])"),
}

# TLDs that collide with common file extensions (report.zip, script.py, run.sh).
# A domain ending in one of these is kept only if it also appeared as a URL host.
_AMBIGUOUS_TLDS = {"zip", "mov", "py", "sh", "ps", "pl", "rs", "md", "so", "pw", "rar", "app", "bin"}

_TRAILING_PUNCT = ".,;:!?)]}'\""

TYPE_ORDER = ["url", "domain", "ipv4", "ipv6", "email", "md5", "sha1", "sha256", "sha512", "cve"]


@lru_cache(maxsize=1)
def _tlds() -> frozenset[str]:
    data = resources.files("cti_extractor").joinpath("data/tlds.txt").read_text(encoding="utf-8")
    return frozenset(
        line.strip().lower() for line in data.splitlines() if line.strip() and not line.startswith("#")
    )


# Special-use names (RFC 6761/7686) that IANA's root-zone list leaves out.
# .onion is how ransomware leak sites and Tor C2 are written.
_SPECIAL_USE_TLDS = frozenset({"onion"})


def _valid_tld(domain: str) -> bool:
    tld = domain.rsplit(".", 1)[-1].lower()
    return tld in _tlds() or tld in _SPECIAL_USE_TLDS


def _is_private(ip: str) -> bool:
    return not ipaddress.ip_address(ip).is_global


@lru_cache(maxsize=1)
def _benign() -> tuple[frozenset[str], tuple[str, ...]]:
    """(exact domains, public suffixes) from data/benign_domains.txt."""
    data = resources.files("cti_extractor").joinpath("data/benign_domains.txt").read_text(encoding="utf-8")
    entries = [line.strip().lower() for line in data.splitlines() if line.strip() and not line.startswith("#")]
    return frozenset(e for e in entries if not e.startswith(".")), tuple(e for e in entries if e.startswith("."))


def is_benign_domain(domain: str) -> bool:
    domain = domain.lower().rstrip(".")
    exact, suffixes = _benign()
    if domain.endswith(suffixes):
        return True
    parts = domain.split(".")
    return any(".".join(parts[i:]) in exact for i in range(len(parts) - 1))


# "version 1.1.3.0", "v1.2.3.4", "ver. 10.0.0.1" are version numbers, not IPs.
_VERSION_BEFORE = re.compile(r"(?:\bversion|\bver\.?|\bv)\s*$", re.I)

_NETWORK_NAMES = ("domain", "url", "email")


def _url_host(url: str) -> str:
    # Half-defanged text such as "http://1.2.3[.]4/" makes urlsplit raise
    # "Invalid IPv6 URL" because of the brackets; treat it as having no host.
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _host(kind: str, value: str) -> str:
    if kind == "url":
        return _url_host(value)
    if kind == "email":
        return value.rsplit("@", 1)[-1]
    return value


def _find(text: str) -> list[tuple[str, str]]:
    """Every (type, value) occurrence in `text`, in order of type."""
    found: list[tuple[str, str]] = []

    urls = [m.group().rstrip(_TRAILING_PUNCT) for m in _URL.finditer(text)]
    found += [("url", u) for u in urls]
    url_hosts = {_url_host(u) for u in urls}

    for m in _IPV4.finditer(text):
        if not _VERSION_BEFORE.search(text[max(0, m.start() - 12):m.start()]):
            found.append(("ipv4", m.group()))
    for m in _IPV6.finditer(text):
        try:
            found.append(("ipv6", str(ipaddress.IPv6Address(m.group()))))
        except ValueError:
            pass

    found += [("email", m.group().lower()) for m in _EMAIL.finditer(text) if _valid_tld(m.group())]

    for m in _DOMAIN.finditer(text):
        domain = m.group().lower()
        if not _valid_tld(domain):
            continue
        tld = domain.rsplit(".", 1)[-1]
        if tld in _AMBIGUOUS_TLDS and domain not in url_hosts:
            continue
        found.append(("domain", domain))

    for kind, pattern in _HASHES.items():
        found += [(kind, m.group().lower()) for m in pattern.finditer(text)]
    found += [("cve", m.group().upper()) for m in _CVE.finditer(text)]
    return found


def extract_iocs(text: str, include_private: bool = True, include_references: bool = False) -> list[Indicator]:
    """Extract and deduplicate IOCs from raw (possibly defanged) text.

    Pass the ORIGINAL text: comparing it with the refanged text tells us which
    indicators the author defanged. Analysts defang real IOCs and leave citations
    alone, so in a report that defangs anything, plain domains/URLs/emails are
    treated as references. Domains on the benign list are always references.
    References are dropped unless `include_references` is set.
    """
    found = _find(refang(text))
    counts = Counter(found)
    plain = Counter(_find(text))
    defanged = {key for key, n in counts.items() if n > plain[key]}
    # A domain is defanged if any URL/email on it was.
    defanged_hosts = {_host(k, v) for k, v in defanged if k in _NETWORK_NAMES}
    report_defangs = any(k in _NETWORK_NAMES or k in ("ipv4", "ipv6") for k, _ in defanged)

    indicators: list[Indicator] = []
    seen: set[tuple[str, str]] = set()
    for key in found:  # preserve first-appearance order
        if key in seen:
            continue
        seen.add(key)
        kind, value = key
        private = kind in ("ipv4", "ipv6") and _is_private(value)
        if private and not include_private:
            continue
        is_defanged = key in defanged or (kind in _NETWORK_NAMES and _host(kind, value) in defanged_hosts)
        reference = kind in _NETWORK_NAMES and (
            is_benign_domain(_host(kind, value)) or (report_defangs and not is_defanged)
        )
        if reference and not include_references:
            continue
        indicators.append(Indicator(type=kind, value=value, count=counts[key], private=private,
                                    defanged=is_defanged, reference=reference))

    indicators.sort(key=lambda i: TYPE_ORDER.index(i.type))
    return indicators
