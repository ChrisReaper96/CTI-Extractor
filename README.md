# CTI-Extractor

[![tests](https://github.com/ChrisReaper96/CTI-Extractor/actions/workflows/tests.yml/badge.svg)](https://github.com/ChrisReaper96/CTI-Extractor/actions/workflows/tests.yml)

CTI-Extractor is an offline, rule-based Python tool that extracts IOCs, CVEs, MITRE ATT&CK techniques and named threat actors, malware and tools from threat-intelligence reports (text, HTML or PDF).

## Example

Input (`snippet.txt`):

```
APT29 operators sent spearphishing links (T1566.002) and used Mimikatz for credential dumping.
The loader beaconed to hxxps://update-check[.]net/api and 185.220.101[.]4.
SHA256: 3f786850e387550fdab836ed7e6dc881de23001b6e3b0c8de1d6b6b6b3e1a7c2
Initial access exploited CVE-2023-4966.
```

`cti-extract extract snippet.txt` (output shortened; all values are unchanged):

```json
{
  "indicators": [
    {"type": "url",    "value": "https://update-check.net/api", "count": 1, "private": false, "defanged": true,  "reference": false},
    {"type": "domain", "value": "update-check.net",             "count": 1, "private": false, "defanged": true,  "reference": false},
    {"type": "ipv4",   "value": "185.220.101.4",                "count": 1, "private": false, "defanged": true,  "reference": false},
    {"type": "sha256", "value": "3f786850e387550fdab836ed7e6dc881de23001b6e3b0c8de1d6b6b6b3e1a7c2", "count": 1, "private": false, "defanged": false, "reference": false},
    {"type": "cve",    "value": "CVE-2023-4966",                "count": 1, "private": false, "defanged": false, "reference": false}
  ],
  "techniques": [
    {"id": "T1566.002", "name": "Spearphishing Link", "tactics": ["initial-access"], "count": 1, "matched_by": ["id"], "legacy_ids": []}
  ],
  "entities": [
    {"type": "actor", "id": "G0016", "name": "APT29",    "count": 1, "matched_aliases": ["APT29"]},
    {"type": "tool",  "id": "S0002", "name": "Mimikatz", "count": 1, "matched_aliases": ["Mimikatz"]}
  ]
}
```

The output has no technique for "credential dumping". The tool matches techniques only by ATT&CK ID or exact technique name, not by free-text descriptions (see [Limitations](#limitations)).

The `sync` command also writes a STIX 2.1 bundle for each advisory. Here is one indicator from `intel/advisories/AA26-293A/v1/bundle.stix.json` (the `created`, `modified` and `created_by_ref` fields are omitted):

```json
{
  "type": "indicator",
  "spec_version": "2.1",
  "id": "indicator--6160e6b8-82cd-5b9f-8ad7-3a858b6cc6a8",
  "name": "104.26.2.223",
  "pattern": "[ipv4-addr:value = '104.26.2.223']",
  "pattern_type": "stix",
  "valid_from": "2026-10-20T12:00:00.000Z",
  "indicator_types": ["malicious-activity"]
}
```

## Features

- **IOC extraction:** MD5, SHA-1, SHA-256, SHA-512, IPv4, IPv6, domains, URLs, emails and CVEs.
  - Defanged indicators (`hxxp`, `[.]`, `(.)`, `[at]`, ...) are refanged and flagged with `defanged: true`.
  - Domains are checked against the IANA TLD list. Private and reserved IPs are flagged and can be dropped with `--no-private`.
  - If a report defangs any of its IOCs, plain (non-defanged) URLs, domains and emails are treated as citations or contacts and dropped (keep them with `--keep-references`). A small benign-domain list also filters common reference domains.
- **ATT&CK technique mapping:** matches explicit IDs (`T1566.002`) and exact technique names. Revoked IDs are mapped to their current replacement. Name matching stops at the "Mitigations"/"Recommendations" heading, so defender advice such as "enable multi-factor authentication" is not reported as an adversary technique. Explicit IDs in that section still count. The ATT&CK data bundled in the package covers Enterprise ATT&CK only.
- **Actor, malware and tool detection:** uses ATT&CK group and software names plus their aliases, resolved to one canonical ATT&CK ID (for example `G0016`). The `matched_aliases` field shows which alias was found.
- **Inputs:** plain text, HTML and PDF files (PDF needs the optional `pypdf` dependency), http(s) URLs, or stdin.
- **Outputs:** JSON, CSV or Markdown (`--obsidian` writes `[[T1234 — Name]]` links).
- **CISA advisory pipeline:** `cti-extract sync` reads the CISA advisory RSS feed (or takes explicit IDs) and stores each advisory in a versioned on-disk store (`intel/advisories/<ID>/vN/`). Each version keeps:
  - the source page and the extraction result;
  - a STIX 2.1 bundle with deterministic `uuid5` IDs;
  - CISA's own STIX bundle and a precision/recall score against it, when CISA publishes one.

  A new version (with a `diff.json` against the previous one) is written only when CISA revises the page and the results change as a result. If only the extraction output changes, for example after an extractor upgrade, the latest version is reprocessed in place. `build-db` rebuilds a SQLite database of advisories, versions, indicators, techniques, entities and scores from the store.
- **Ground-truth evaluation:** `cti-extract accuracy`, `benchmarks/run_benchmark.py` and `eval/evaluate_against_stix.py` score extraction against CISA's official STIX bundles.
- **Fully offline extraction:** the standard library is the only hard dependency. `update-data` re-downloads the ATT&CK data and the TLD list when you want to refresh them.

## Install and quickstart

Requires Python 3.10+. CI tests Python 3.11 to 3.14.

```
git clone https://github.com/ChrisReaper96/CTI-Extractor.git && cd CTI-Extractor
pip install ".[pdf]"
cti-extract extract samples/fbi-flash-ac-000001-mw-kimsuky-qr.pdf
```

Other commands: `cti-extract extract -f md report.html`, `cti-extract sync AA24-109A`, `cti-extract accuracy`, `cti-extract --help`.

To run the tests: `pip install ".[dev]"`, then `pytest`.

## Evaluation

This evaluation uses 9 held-out joint CISA/FBI #StopRansomware advisories (HTML pages). The extracted IOCs are compared against the STIX bundle CISA publishes with each advisory. The rules were not tuned on these advisories. Full method, per-advisory numbers and error analysis are in [`eval/results.md`](eval/results.md).

| Type | Precision | Recall | F1 | In-text recall |
|---|---|---|---|---|
| md5 | 85.7% | 30.5% | 45.0% | 100.0% |
| sha1 | 91.3% | 41.2% | 56.8% | 100.0% |
| sha256 | 92.1% | 93.2% | 92.6% | 100.0% |
| ipv4 | 50.0% | 99.2% | 66.5% | 100.0% |
| domain | 37.1% | 87.8% | 52.2% | 92.3% |
| url | 95.0% | 100.0% | 97.4% | 100.0% |
| cve | 100.0% | 100.0% | 100.0% | 100.0% |
| technique | 70.0% | 98.6% | 81.9% | 100.0% |
| **all IOCs** | 63.4% | 79.4% | 70.5% | 99.4% |

How to read these numbers:
- **Hash recall is low** because many hashes appear only in the STIX file and not in the advisory text. "In-text recall" counts only values that occur in the text.
- **Precision is a lower bound.** The STIX bundles leave out IOCs that the advisories list in their own text: for example, 105 IPs in AA23-158A's tables and 64 attacker emails in AA24-060A. Those count as false positives here.
- **Domain precision has real errors:** webmail providers taken from attacker email addresses (such as `gmail.com` and `proton.me`), and legitimate services named in the text.
- **PDF input was not evaluated.**

## Limitations

- **Rule-based and deterministic.** It uses regex, the ATT&CK name and alias lists, and a few heuristics. There is no ML model, and it does not understand prose: "dumped credentials from LSASS" is not mapped to T1003 unless the ID or the exact technique name appears.
- **No maliciousness context.** The tool cannot tell an attacker IOC from a victim, sinkhole or benign infrastructure address mentioned in the same report. The STIX export labels every indicator `malicious-activity`.
- **PDFs:** only PDFs with a text layer work. Scanned PDFs need OCR first. Table and multi-column layouts extract differently depending on the publisher.
- **English only.** IOC extraction works on any language, but technique-name and actor-alias matching works only on English text. In a Greek report, for example, IOCs are extracted, but techniques are found only through explicit IDs, and actors only where their names appear in Latin script.
- **Enterprise ATT&CK only.** Mobile and ICS techniques such as T1660 are not recognised.
- **Measured on CISA HTML only.** The evaluation above covers one publisher's HTML template. Results on vendor reports and PDFs are untested.

## Roadmap

- Prose-to-technique detection (mapping descriptions to techniques without an explicit ID or exact name)
- Cross-report correlation of indicators, techniques and actors across stored advisories
- Sigma detection-gap report per advisory
- MISP export and an OpenCTI connector (STIX 2.1 export already exists)
- CISA KEV and EPSS enrichment for extracted CVEs
- Scheduled runs of the CISA sync pipeline (the `sync` command already exists; it is not yet scheduled)
- Additional modules in private development, to be released after publication

## Data and licensing

Report snapshots in `benchmarks/`, `intel/` and `samples/` are public U.S. government publications (CISA advisories and an FBI FLASH marked TLP:CLEAR). [`data/sources.csv`](data/sources.csv) gives the original URL for each one. ATT&CK data is (c) The MITRE Corporation, used under the ATT&CK Terms of Use.

Code is released under the [MIT License](LICENSE).
