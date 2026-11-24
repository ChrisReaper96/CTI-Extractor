"""MITRE ATT&CK technique detection: explicit IDs plus technique-name matching."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from functools import lru_cache

from cti_extractor.attack_data import load_attack
from cti_extractor.matcher import PhraseMatcher
from cti_extractor.models import Technique

_TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

# Technique names that are too common in ordinary prose to imply the technique.
_NAME_STOPLIST = {
    "Software", "Services", "Accessibility Features", "Default Accounts", "Domain Accounts",
    "Local Accounts", "Cloud Accounts", "Local Account", "Domain Account", "Cloud Account",
    "Email Account", "Email Accounts", "Additional Cloud Credentials", "Code Repositories",
    "Hardware", "Websites", "Web Services", "Server", "Domains", "DNS", "Tool", "Malware",
    "Botnet", "Virtual Private Server", "Vulnerabilities", "Exploits", "Digital Certificates",
    "Upload Malware", "Upload Tool", "Install Digital Certificate", "Social Media",
    "Social Media Accounts", "Search Engines", "Threat Intel Vendors", "Purchase Technical Data",
    "Scan Databases", "WHOIS", "Spearphishing Link", "Python", "JavaScript", "Visual Basic",
    "Unix Shell", "Windows Command Shell", "Network Share Connection Removal",
    "Sharepoint", "Confluence", "Messaging Applications", "Clipboard Data", "Junk Data",
    "Binary Padding", "Wi-Fi Networks", "Cloud Groups", "Email Addresses", "Employee Names",
    "Credentials", "Client Configurations", "Firmware", "Network Topology", "IP Addresses",
    "Network Trust Dependencies", "Business Relationships", "Identify Roles", "Determine Physical Locations",
    "Gather Victim Host Information", "Steganography", "Encrypted Channel", "Data Staged",
    "Archive via Utility", "Archive via Library", "Archive via Custom Method",
    "Indicator Removal", "Port Knocking", "Traffic Signaling", "Cron", "At", "Container",
    "Serverless", "Virtualization/Sandbox Evasion", "Time Based Evasion",
    "Proxy", "Compression", "Network Devices", "Artificial Intelligence", "Impersonation",
    "Databases", "Trap", "Keychain", "Chat Messages", "Control Panel", "Data Encoding",
    "Generate Content", "Written Content", "Audio-Visual Content", "Exclusive Control",
    "Mutual Exclusion", "Link Target", "Web Service", "Web Protocols", "Mail Protocols",
    "Cloud Services", "Cloud API", "Native API", "Power Settings", "Remote Services",
    "System Services", "Shared Modules", "System Checks", "Selective Exclusion",
    "Malicious File", "Malicious Link", "Malicious Image", "Delay Execution",
    "Hybrid Identity", "Device Registration", "Standard Encoding", "Windows Service",
}


@lru_cache(maxsize=1)
def _name_index() -> tuple[PhraseMatcher, dict[str, list[str]]]:
    """Map every usable technique name to its ID(s)."""
    techniques = load_attack()["techniques"]
    by_name: dict[str, list[str]] = defaultdict(list)
    for tid, tech in techniques.items():
        by_name[tech["name"]].append(tid)
        if "." in tid:  # "Command and Scripting Interpreter: PowerShell"
            parent = techniques.get(tid.split(".")[0])
            if parent:
                by_name[f"{parent['name']}: {tech['name']}"].append(tid)

    stop = {s.lower() for s in _NAME_STOPLIST}
    # Drop names shared by several techniques (e.g. "Local Account") and stoplisted ones.
    usable = {
        name: ids for name, ids in by_name.items()
        if len(ids) == 1 and name.lower() not in stop and len(name) > 3
    }
    return PhraseMatcher(set(usable)), usable


def extract_techniques(text: str, match_names: bool = True) -> list[Technique]:
    techniques = load_attack()["techniques"]
    counts: Counter[str] = Counter()
    methods: dict[str, set[str]] = defaultdict(set)

    for m in _TECHNIQUE_ID.finditer(text):
        if m.group() in techniques:
            counts[m.group()] += 1
            methods[m.group()].add("id")

    if match_names:
        matcher, ids_by_name = _name_index()
        for name, n in matcher.find(text).items():
            tid = ids_by_name[name][0]
            counts[tid] += n
            methods[tid].add("name")

    return [
        Technique(
            id=tid,
            name=techniques[tid]["name"],
            tactics=techniques[tid]["tactics"],
            count=counts[tid],
            matched_by=sorted(methods[tid]),
        )
        for tid in sorted(counts)
    ]
