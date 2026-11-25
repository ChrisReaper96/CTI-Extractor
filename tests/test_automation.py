"""Storage, versioning, feed sync, STIX export and database (A1-A4), all offline."""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cti_extractor import extract
from cti_extractor.db import accuracy, build_db
from cti_extractor.feed import (
    FeedItem, find_stix_link, last_revised, parse_feed, published_from_id, sync_feed, sync_items,
)
from cti_extractor.stix_export import to_stix_bundle
from cti_extractor.store import Store

CORPUS = Path(__file__).parent.parent / "benchmarks" / "cisa"
PAGE = (CORPUS / "aa24-131a.html").read_bytes()
STIX = (CORPUS / "aa24-131a.stix.json").read_bytes()
URL = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-131a"
NEW_HASH = "ab" * 32

FEED = f"""<?xml version="1.0"?><rss version="2.0"><channel>
<item><title>#StopRansomware: Black Basta</title><link>{URL}</link>
<pubDate>Thu, 07 Nov 2024 12:00:00 +0000</pubDate></item>
<item><title>Some analysis report</title><link>https://www.cisa.gov/news-events/analysis-reports/ar24-1</link></item>
</channel></rss>""".encode()


class FakeWeb:
    """Serves the feed, the advisory page and its STIX file; records requests."""

    def __init__(self, page=PAGE):
        self.page, self.requests = page, []

    def __call__(self, url):
        self.requests.append(url)
        if url.endswith(".xml"):
            return FEED, "application/rss+xml"
        if url.endswith(".json"):
            return STIX, "application/json"
        return self.page, "text/html"


def _sync(store, web):
    return sync_feed(store, fetch=web, delay=0, log=lambda _: None)


# --- feed ---------------------------------------------------------------------

def test_parse_feed_keeps_advisories_and_dates_them_from_the_id():
    [item] = parse_feed(FEED)  # the analysis report has no advisory ID
    assert item.id == "AA24-131A" and item.title.startswith("#StopRansomware")
    assert item.published.date().isoformat() == "2024-05-10"  # day 131 of 2024


def test_published_from_id():
    assert published_from_id("AA24-109A").date().isoformat() == "2024-04-18"


def test_find_stix_link_picks_newest_upload():
    link = find_stix_link(PAGE)
    assert link.startswith("https://www.cisa.gov/sites/default/files/2024-11/") and link.endswith(".json")


def test_last_revised():
    assert last_revised(PAGE).startswith("20")


# --- store and versioning -------------------------------------------------------

def test_first_sync_stores_everything(tmp_path):
    store = Store(tmp_path)
    assert _sync(store, FakeWeb()) == {"AA24-131A": "new"}
    v1 = tmp_path / "advisories" / "AA24-131A" / "v1"
    assert {p.name for p in v1.iterdir()} == {
        "source.html", "report.json", "bundle.stix.json", "cisa.stix.json", "score.json"}
    meta = store.meta("AA24-131A")
    assert meta["versions"][0]["has_cisa_stix"] and meta["published"].startswith("2024-05-10")
    scores = {s["type"]: s for s in json.loads((v1 / "score.json").read_text())}
    assert scores["domain"]["true_positives"] == 2  # moereng.com, exckicks.com


def test_unchanged_page_is_not_a_new_version(tmp_path):
    store = Store(tmp_path)
    _sync(store, FakeWeb())
    assert _sync(store, FakeWeb()) == {"AA24-131A": "unchanged"}
    assert len(store.meta("AA24-131A")["versions"]) == 1


def test_revision_creates_v2_with_diff(tmp_path):
    store = Store(tmp_path)
    _sync(store, FakeWeb())
    revised = PAGE.replace(b"</body>", f"<p>New loader SHA256 {NEW_HASH}</p></body>".encode())
    assert _sync(store, FakeWeb(revised)) == {"AA24-131A": "revised"}
    diff = json.loads((tmp_path / "advisories" / "AA24-131A" / "v2" / "diff.json").read_text())
    assert diff == {"indicators": {"added": [f"sha256:{NEW_HASH}"], "removed": []}}


def test_text_noise_without_new_intel_is_not_a_version(tmp_path):
    store = Store(tmp_path)
    _sync(store, FakeWeb())
    noisy = PAGE.replace(b"</body>", b"<p>Related: see our other advisories this week.</p></body>")
    assert _sync(store, FakeWeb(noisy)) == {"AA24-131A": "text-changed"}
    assert len(store.meta("AA24-131A")["versions"]) == 1


def test_extractor_change_reprocesses_in_place(tmp_path):
    store = Store(tmp_path)
    _sync(store, FakeWeb())
    meta_path = tmp_path / "advisories" / "AA24-131A" / "meta.json"
    meta = json.loads(meta_path.read_text())
    meta["versions"][0]["results_sha256"] = "older-extractor"  # as if extracted by an older version
    meta_path.write_text(json.dumps(meta))
    assert _sync(store, FakeWeb()) == {"AA24-131A": "reprocessed"}
    meta = store.meta("AA24-131A")
    assert len(meta["versions"]) == 1 and meta["versions"][0]["reprocessed"]


def test_one_bad_page_does_not_stop_the_run(tmp_path):
    def broken(url):
        raise OSError("403 Forbidden")
    item = FeedItem("AA24-131A", "x", URL, datetime.now(timezone.utc))
    assert sync_items(Store(tmp_path), [item], fetch=broken, delay=0, log=lambda _: None) == {
        "AA24-131A": "error: 403 Forbidden"}


def test_rejects_non_advisory_ids(tmp_path):
    with pytest.raises(ValueError):
        Store(tmp_path).ingest("../etc", PAGE, "x", datetime.now(timezone.utc))


# --- STIX export ----------------------------------------------------------------

def _bundle(text, adv="AA00-001A"):
    return to_stix_bundle(extract(text), adv, "Test", datetime(2024, 1, 1, tzinfo=timezone.utc))


def test_stix_ids_are_deterministic():
    text = "APT29 used T1566 and Mimikatz from evil[.]com"
    assert _bundle(text) == _bundle(text)


def test_stix_patterns_and_objects():
    b = _bundle("APT29 used T1566 and Mimikatz. C2 evil[.]com, 10.0.0.5. CVE-2023-38831. "
                f"Hash {NEW_HASH}")
    by_type = {}
    for o in b["objects"]:
        by_type.setdefault(o["type"], []).append(o)
    patterns = {o["pattern"] for o in by_type["indicator"]}
    assert "[domain-name:value = 'evil.com']" in patterns
    assert f"[file:hashes.'SHA-256' = '{NEW_HASH}']" in patterns
    assert not any("10.0.0.5" in p for p in patterns)  # private IPs are not shared
    assert by_type["vulnerability"][0]["name"] == "CVE-2023-38831"
    assert by_type["intrusion-set"][0]["name"] == "APT29"
    rels = by_type["relationship"]
    assert {r["relationship_type"] for r in rels} == {"uses"} and all("Inferred" in r["description"] for r in rels)
    assert len(by_type["report"][0]["object_refs"]) == len(b["objects"]) - 2  # all but identity + report


def test_stix_pattern_quotes_are_escaped():
    from cti_extractor.stix_export import indicator_pattern
    assert indicator_pattern("url", "http://x.com/a'b") == "[url:value = 'http://x.com/a\\'b']"


# --- database -------------------------------------------------------------------

def test_build_db_and_accuracy(tmp_path):
    store = Store(tmp_path / "intel")
    _sync(store, FakeWeb())
    counts = build_db(store, tmp_path / "cti.db")
    assert counts["advisories"] == 1 and counts["indicators"] > 0 and counts["scores"] > 0
    con = sqlite3.connect(tmp_path / "cti.db")
    assert con.execute("SELECT COUNT(*) FROM latest_techniques").fetchone()[0] == counts["techniques"]
    con.close()
    acc = accuracy(tmp_path / "cti.db")
    assert acc["domain"]["tp"] == 2 and acc["domain"]["advisories"] == 1
