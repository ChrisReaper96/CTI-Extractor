"""Render a Report as JSON, CSV or Markdown."""

from __future__ import annotations

import csv
import io
import json

from cti_extractor.models import Report


def to_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def _notes(i) -> str:
    return ";".join(n for n, on in (("private", i.private), ("defanged", i.defanged),
                                    ("reference", i.reference)) if on)


def to_csv(report: Report) -> str:
    """One row per finding: category, type, value, name, count, details."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["category", "type", "value", "name", "count", "details"])
    for i in report.indicators:
        writer.writerow(["indicator", i.type, i.value, "", i.count, _notes(i)])
    for t in report.techniques:
        writer.writerow(["technique", "attack-pattern", t.id, t.name, t.count, ";".join(t.tactics)])
    for e in report.entities:
        writer.writerow(["entity", e.type, e.id, e.name, e.count, ";".join(e.matched_aliases)])
    return buf.getvalue()


def _md_escape(value: str) -> str:
    return value.replace("|", "\\|")


def to_markdown(report: Report, obsidian: bool = False) -> str:
    """Markdown summary. With `obsidian`, techniques become [[T1234 — Name]] wikilinks."""
    lines = [f"# CTI Extraction — {_md_escape(report.source)}", ""]

    lines += ["## Threat Actors & Software", ""]
    if report.entities:
        lines += ["| Type | ATT&CK ID | Name | Mentions | Matched as |", "|---|---|---|---|---|"]
        for e in report.entities:
            lines.append(
                f"| {e.type} | {e.id} | {_md_escape(e.name)} | {e.count} | {_md_escape(', '.join(e.matched_aliases))} |"
            )
    else:
        lines.append("_None found._")
    lines.append("")

    lines += ["## MITRE ATT&CK Techniques", ""]
    if report.techniques:
        lines += ["| ID | Technique | Tactics | Mentions | Matched by |", "|---|---|---|---|---|"]
        for t in report.techniques:
            name = f"[[{t.id} — {t.name}\\|{t.name}]]" if obsidian else t.name
            by = ", ".join(t.matched_by) + (f" (as {', '.join(t.legacy_ids)})" if t.legacy_ids else "")
            lines.append(f"| {t.id} | {name} | {', '.join(t.tactics)} | {t.count} | {by} |")
    else:
        lines.append("_None found._")
    lines.append("")

    lines += ["## Indicators of Compromise", ""]
    if report.indicators:
        lines += ["| Type | Value | Mentions | Note |", "|---|---|---|---|"]
        for i in report.indicators:
            lines.append(f"| {i.type} | `{_md_escape(i.value)}` | {i.count} | {_notes(i).replace(';', ', ')} |")
    else:
        lines.append("_None found._")
    lines.append("")
    return "\n".join(lines)


FORMATS = {"json": to_json, "csv": to_csv, "md": to_markdown}
