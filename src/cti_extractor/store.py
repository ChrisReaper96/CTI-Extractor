"""On-disk advisory store with versioning.

Layout (everything is plain files, so git history is the audit trail):

    intel/advisories/AA24-109A/
        meta.json              id, title, url, published, list of versions
        v1/source.html         the page as fetched (lets us re-extract later)
        v1/report.json         extraction result
        v1/bundle.stix.json    our STIX 2.1 export
        v1/cisa.stix.json      CISA's own STIX bundle, if published (ground truth)
        v1/score.json          precision/recall against cisa.stix.json, if present
        v2/...                 a later CISA revision
        v2/diff.json           what changed compared with v1

When is something a new version? Two fingerprints are kept:
  - text_sha256:    the page text (whitespace-normalised)
  - results_sha256: the extracted IOCs / technique IDs / entity IDs
A new version needs BOTH to change: CISA revised the page AND the intelligence changed.
  - text changed, results same  -> layout/prose noise: only `last_checked` is updated
  - text same, results changed  -> our extractor changed: the latest version is
                                   re-processed in place (`reprocessed` is recorded)
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from cti_extractor import __version__
from cti_extractor.attack_data import load_attack
from cti_extractor.evaluate import load_ground_truth, score
from cti_extractor.extractor import extract
from cti_extractor.ingest import bytes_to_text
from cti_extractor.models import Entity, Indicator, Report, Technique
from cti_extractor.stix_export import to_stix_bundle

ADVISORY_ID = re.compile(r"^[A-Z]{2}\d{2}-\d{3}[A-Z]$")


def extractor_version() -> str:
    return f"{__version__}+attack-{load_attack().get('built', 'unknown')}"


def text_fingerprint(text: str) -> str:
    return hashlib.sha256(" ".join(text.split()).encode("utf-8")).hexdigest()


def _intel_keys(report: Report) -> dict[str, list[str]]:
    return {
        "indicators": sorted(f"{i.type}:{i.value}" for i in report.indicators),
        "techniques": sorted(t.id for t in report.techniques),
        "entities": sorted(e.id for e in report.entities),
    }


def results_fingerprint(report: Report) -> str:
    return hashlib.sha256(json.dumps(_intel_keys(report), sort_keys=True).encode()).hexdigest()


def diff_reports(old: Report, new: Report) -> dict:
    """{category: {"added": [...], "removed": [...]}} for categories that changed."""
    a, b = _intel_keys(old), _intel_keys(new)
    out = {}
    for cat in a:
        added, removed = sorted(set(b[cat]) - set(a[cat])), sorted(set(a[cat]) - set(b[cat]))
        if added or removed:
            out[cat] = {"added": added, "removed": removed}
    return out


def report_from_dict(d: dict) -> Report:
    return Report(
        source=d["source"],
        indicators=[Indicator(**i) for i in d.get("indicators", [])],
        techniques=[Technique(**t) for t in d.get("techniques", [])],
        entities=[Entity(**e) for e in d.get("entities", [])],
    )


def _write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


class Store:
    def __init__(self, root: str | Path = "intel"):
        self.root = Path(root)
        self.advisories = self.root / "advisories"

    def ids(self) -> list[str]:
        if not self.advisories.is_dir():
            return []
        return sorted(p.name for p in self.advisories.iterdir() if (p / "meta.json").is_file())

    def meta(self, advisory_id: str) -> dict | None:
        path = self.advisories / advisory_id / "meta.json"
        return _read_json(path) if path.is_file() else None

    def load_report(self, advisory_id: str, version: int | None = None) -> Report:
        meta = self.meta(advisory_id)
        v = version or meta["versions"][-1]["version"]
        return report_from_dict(_read_json(self.advisories / advisory_id / f"v{v}" / "report.json"))

    def _write_version(self, vdir: Path, meta: dict, version: int, report: Report, html: bytes,
                       text: str, cisa_stix: bytes | None) -> dict:
        vdir.mkdir(parents=True, exist_ok=True)
        (vdir / "source.html").write_bytes(html)
        _write_json(vdir / "report.json", report.to_dict())
        published = datetime.fromisoformat(meta["published"])
        _write_json(vdir / "bundle.stix.json",
                    to_stix_bundle(report, meta["id"], meta["title"], published, meta.get("url"), version))
        entry = {"has_cisa_stix": cisa_stix is not None}
        if cisa_stix is not None:
            (vdir / "cisa.stix.json").write_bytes(cisa_stix)
            scores = score(report, load_ground_truth(vdir / "cisa.stix.json"), text=text)
            _write_json(vdir / "score.json", [s.to_dict() for s in scores])
        return entry

    def ingest(
        self,
        advisory_id: str,
        html: bytes,
        title: str,
        published: datetime,
        url: str | None = None,
        cisa_stix: bytes | None = None,
        now: datetime | None = None,
        last_revised: str | None = None,
    ) -> str:
        """Store one fetched advisory. Returns "new", "revised", "reprocessed",
        "text-changed" or "unchanged"."""
        advisory_id = advisory_id.upper()
        if not ADVISORY_ID.match(advisory_id):
            raise ValueError(f"Not an advisory ID: {advisory_id}")
        now_s = (now or datetime.now(timezone.utc)).isoformat(timespec="seconds")
        text = bytes_to_text(html, ctype="text/html")
        report = extract(text, source=url or advisory_id)
        t_fp, r_fp = text_fingerprint(text), results_fingerprint(report)
        adir = self.advisories / advisory_id
        meta = self.meta(advisory_id)

        if meta is None:
            meta = {"id": advisory_id, "title": title, "url": url,
                    "published": published.isoformat(), "versions": []}
            status, version = "new", 1
        else:
            if last_revised:
                meta["last_revised"] = last_revised
            last = meta["versions"][-1]
            text_changed, results_changed = t_fp != last["text_sha256"], r_fp != last["results_sha256"]
            stix_appeared = cisa_stix is not None and not last.get("has_cisa_stix")
            meta["last_checked"] = now_s
            if text_changed and results_changed:
                status, version = "revised", last["version"] + 1
            elif results_changed or stix_appeared:
                # Same page, different output (extractor upgrade) or CISA added a STIX
                # file later: redo the latest version in place.
                vdir = adir / f"v{last['version']}"
                last.update(self._write_version(vdir, meta, last["version"], report, html, text, cisa_stix))
                last.update(results_sha256=r_fp, text_sha256=t_fp)
                last.setdefault("reprocessed", []).append({"at": now_s, "extractor": extractor_version()})
                _write_json(adir / "meta.json", meta)
                return "reprocessed"
            else:
                if text_changed:
                    last["text_sha256"] = t_fp
                _write_json(adir / "meta.json", meta)
                return "text-changed" if text_changed else "unchanged"

        vdir = adir / f"v{version}"
        entry = self._write_version(vdir, meta, version, report, html, text, cisa_stix)
        if version > 1:
            _write_json(vdir / "diff.json", diff_reports(self.load_report(advisory_id, version - 1), report))
        meta["title"] = title or meta["title"]
        if last_revised:
            meta["last_revised"] = last_revised
        meta["versions"].append({
            "version": version, "fetched": now_s, "text_sha256": t_fp, "results_sha256": r_fp,
            "extractor": extractor_version(), **entry,
        })
        meta["last_checked"] = now_s
        _write_json(adir / "meta.json", meta)
        return status


__all__ = ["Store", "diff_reports", "results_fingerprint", "text_fingerprint"]
