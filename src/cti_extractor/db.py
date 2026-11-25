"""Build a SQLite database from the advisory store, for querying across reports.

The database is a derived artifact: it is rebuilt from intel/advisories/ on every
run and not committed (a binary that changes daily would bloat git history).

Every table has all versions; the latest_* views show only each advisory's newest one.
Example:
    SELECT technique_id, name, COUNT(*) AS advisories
    FROM latest_techniques GROUP BY technique_id ORDER BY advisories DESC LIMIT 10;
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from cti_extractor.store import Store

SCHEMA = """
CREATE TABLE advisories (
    id TEXT PRIMARY KEY, title TEXT, url TEXT, published TEXT,
    latest_version INTEGER, last_checked TEXT
);
CREATE TABLE versions (
    advisory_id TEXT, version INTEGER, fetched TEXT, extractor TEXT,
    text_sha256 TEXT, results_sha256 TEXT, has_cisa_stix INTEGER,
    PRIMARY KEY (advisory_id, version)
);
CREATE TABLE indicators (
    advisory_id TEXT, version INTEGER, type TEXT, value TEXT, count INTEGER,
    private INTEGER, defanged INTEGER, reference INTEGER
);
CREATE TABLE techniques (
    advisory_id TEXT, version INTEGER, technique_id TEXT, name TEXT, tactics TEXT,
    count INTEGER, matched_by TEXT
);
CREATE TABLE entities (
    advisory_id TEXT, version INTEGER, entity_id TEXT, type TEXT, name TEXT,
    count INTEGER, aliases TEXT
);
CREATE TABLE scores (
    advisory_id TEXT, version INTEGER, type TEXT, tp INTEGER, fp INTEGER, fn INTEGER,
    fn_not_in_text INTEGER, precision REAL, recall REAL, text_recall REAL
);
CREATE INDEX idx_ind_value ON indicators(value);
CREATE INDEX idx_tech ON techniques(technique_id);
CREATE INDEX idx_ent ON entities(entity_id);
"""

_LATEST = """
CREATE VIEW latest_{t} AS
SELECT x.* FROM {t} x JOIN advisories a
  ON a.id = x.advisory_id AND a.latest_version = x.version;
"""


def accuracy(db_path: str | Path) -> dict[str, dict]:
    """Micro-averaged precision / recall / in-text recall per type over the latest
    version of every advisory that has a CISA STIX bundle. Precision is a lower
    bound: CISA bundles omit some real IOCs (see benchmarks/README.md)."""
    con = sqlite3.connect(db_path)
    try:
        rows = con.execute("""
            SELECT type, SUM(tp), SUM(fp), SUM(fn), SUM(fn_not_in_text), COUNT(DISTINCT advisory_id)
            FROM latest_scores GROUP BY type""").fetchall()
    finally:
        con.close()
    out = {}
    for kind, tp, fp, fn, absent, n in rows:
        out[kind] = {
            "advisories": n, "tp": tp, "fp": fp, "fn": fn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "text_recall": tp / (tp + fn - absent) if tp + fn - absent else None,
        }
    return out


def build_db(store: Store, db_path: str | Path) -> dict:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = db_path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    con = sqlite3.connect(tmp)
    try:
        con.executescript(SCHEMA)
        for t in ("indicators", "techniques", "entities", "scores"):
            con.executescript(_LATEST.format(t=t))

        for adv in store.ids():
            meta = store.meta(adv)
            con.execute("INSERT INTO advisories VALUES (?,?,?,?,?,?)", (
                adv, meta["title"], meta.get("url"), meta["published"],
                meta["versions"][-1]["version"], meta.get("last_checked")))
            for v in meta["versions"]:
                n = v["version"]
                con.execute("INSERT INTO versions VALUES (?,?,?,?,?,?,?)", (
                    adv, n, v["fetched"], v.get("extractor"), v["text_sha256"],
                    v["results_sha256"], int(v.get("has_cisa_stix", False))))
                r = store.load_report(adv, n)
                con.executemany("INSERT INTO indicators VALUES (?,?,?,?,?,?,?,?)", [
                    (adv, n, i.type, i.value, i.count, int(i.private), int(i.defanged), int(i.reference))
                    for i in r.indicators])
                con.executemany("INSERT INTO techniques VALUES (?,?,?,?,?,?,?)", [
                    (adv, n, t.id, t.name, ",".join(t.tactics), t.count, ",".join(t.matched_by))
                    for t in r.techniques])
                con.executemany("INSERT INTO entities VALUES (?,?,?,?,?,?,?)", [
                    (adv, n, e.id, e.type, e.name, e.count, ",".join(e.matched_aliases))
                    for e in r.entities])
                score_file = store.advisories / adv / f"v{n}" / "score.json"
                if score_file.is_file():
                    con.executemany("INSERT INTO scores VALUES (?,?,?,?,?,?,?,?,?,?)", [
                        (adv, n, s["type"], s["true_positives"], s["false_positives"],
                         s["false_negatives"], s.get("not_in_text", 0), s["precision"],
                         s["recall"], s.get("text_recall"))
                        for s in json.loads(score_file.read_text(encoding="utf-8"))])
        con.commit()
        counts = {t: con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                  for t in ("advisories", "versions", "indicators", "techniques", "entities", "scores")}
    finally:
        con.close()
    tmp.replace(db_path)  # atomic: readers never see a half-built database
    return counts
