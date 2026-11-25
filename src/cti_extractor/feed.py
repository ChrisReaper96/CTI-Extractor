"""Fetch CISA advisories (RSS feed or explicit IDs) into the Store.

Every advisory currently in the feed is re-fetched on each run, not only new ones:
that is how CISA revisions are noticed. The feed holds a few dozen items, so this
is cheap. `fetch` is injectable so tests run offline.
"""

from __future__ import annotations

import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from html import unescape
from typing import Callable

from cti_extractor.ingest import fetch as http_fetch
from cti_extractor.store import Store

FEED_URL = "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml"
ADVISORY_URL = "https://www.cisa.gov/news-events/cybersecurity-advisories/{id}"
CISA_BASE = "https://www.cisa.gov"

_ID_IN_LINK = re.compile(r"/([a-z]{2}\d{2}-\d{3}[a-z])/?$", re.I)
# CISA attaches STIX as /sites/default/files/YYYY-MM/<name>.stix....json ; a revised
# advisory keeps the old file too, so the newest upload month wins.
_STIX_HREF = re.compile(r'href="(/sites/default/files/(\d{4}-\d{2})/[^"]*stix[^"]*\.json)"', re.I)
_TITLE = re.compile(r"<title>(.*?)</title>", re.I | re.S)

Fetch = Callable[[str], tuple[bytes, str]]


@dataclass
class FeedItem:
    id: str
    title: str
    url: str
    published: datetime


def parse_feed(xml: bytes) -> list[FeedItem]:
    items = []
    for item in ET.fromstring(xml).iter("item"):
        link = (item.findtext("link") or "").strip()
        m = _ID_IN_LINK.search(link)
        if not m:
            continue  # analysis reports etc. without an advisory ID
        adv = m.group(1).upper()
        # pubDate can be the date of the latest revision; the ID encodes the release date.
        try:
            published = published_from_id(adv)
        except ValueError:
            pub = item.findtext("pubDate")
            published = parsedate_to_datetime(pub) if pub else datetime.now(timezone.utc)
        items.append(FeedItem(adv, (item.findtext("title") or "").strip(), link, published))
    return items


def find_stix_link(html: bytes) -> str | None:
    links = _STIX_HREF.findall(html.decode("utf-8", errors="replace"))
    if not links:
        return None
    path, _month = max(links, key=lambda pm: pm[1])
    return CISA_BASE + path


_LAST_REVISED = re.compile(r'field-last-updated.*?<time datetime="([^"]+)"', re.I | re.S)


def published_from_id(advisory_id: str) -> datetime:
    """CISA IDs encode the release date: AA24-109A = 2024, day-of-year 109 (18 April)."""
    year, day = int(advisory_id[2:4]), int(advisory_id[5:8])
    return datetime(2000 + year, 1, 1, 12, tzinfo=timezone.utc) + timedelta(days=day - 1)


def last_revised(html: bytes) -> str | None:
    m = _LAST_REVISED.search(html.decode("utf-8", errors="replace"))
    return m.group(1) if m else None


def page_title(html: bytes) -> str:
    m = _TITLE.search(html.decode("utf-8", errors="replace"))
    title = unescape(m.group(1)).strip() if m else ""
    return re.sub(r"\s*\|\s*CISA\s*$", "", title)


def sync_items(store: Store, items: list[FeedItem], fetch: Fetch = http_fetch,
               delay: float = 1.0, log: Callable[[str], None] = print) -> dict[str, str]:
    """Fetch and store each item. Returns {advisory_id: status}; failures are
    recorded as "error: ..." so one bad page does not stop the run."""
    results = {}
    for n, item in enumerate(items):
        if n and delay:
            time.sleep(delay)  # be polite to cisa.gov
        stix = None
        try:
            html, _ = fetch(item.url)
            stix_url = find_stix_link(html)
            stix = fetch(stix_url)[0] if stix_url else None
            status = store.ingest(item.id, html, item.title or page_title(html), item.published,
                                  url=item.url, cisa_stix=stix, last_revised=last_revised(html))
        except Exception as exc:  # noqa: BLE001 - keep going, report at the end
            status = f"error: {exc}"
        results[item.id] = status
        log(f"{item.id}: {status}{' (+CISA STIX)' if stix and not status.startswith('error') else ''}")
    return results


def items_for_ids(ids: list[str]) -> list[FeedItem]:
    """Feed items for explicit advisory IDs (backfilling history)."""
    return [FeedItem(i.upper(), "", ADVISORY_URL.format(id=i.lower()), published_from_id(i.upper()))
            for i in ids]


def sync_feed(store: Store, feed_url: str = FEED_URL, limit: int | None = None,
              fetch: Fetch = http_fetch, delay: float = 1.0, log: Callable[[str], None] = print) -> dict[str, str]:
    items = parse_feed(fetch(feed_url)[0])
    return sync_items(store, items[:limit] if limit else items, fetch=fetch, delay=delay, log=log)
