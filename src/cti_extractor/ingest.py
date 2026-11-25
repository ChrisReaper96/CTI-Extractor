"""Load report text from files (txt/md/html/pdf) or URLs."""

from __future__ import annotations

import urllib.request
from html.parser import HTMLParser
from pathlib import Path

MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024
_USER_AGENT = "Mozilla/5.0 (compatible; CTI-Extractor/0.1)"


class _TextExtractor(HTMLParser):
    _SKIP = {"script", "style", "noscript", "svg", "head"}
    _BLOCK = {"p", "div", "br", "li", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "section", "article"}

    def __init__(self) -> None:
        super().__init__()
        self._parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in self._SKIP:
            self._skip_depth += 1
        elif tag in self._BLOCK:
            self._parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self._SKIP and self._skip_depth:
            self._skip_depth -= 1
        elif tag in self._BLOCK:
            self._parts.append("\n")

    def handle_data(self, data):
        if not self._skip_depth:
            self._parts.append(data)

    def text(self) -> str:
        return "".join(self._parts)


def html_to_text(html: str) -> str:
    parser = _TextExtractor()
    parser.feed(html)
    return parser.text()


def pdf_to_text(data: bytes) -> str:
    try:
        from pypdf import PdfReader
    except ImportError as exc:
        raise RuntimeError("PDF support needs pypdf: pip install 'cti-extractor[pdf]'") from exc
    from io import BytesIO

    reader = PdfReader(BytesIO(data))
    return "\n".join(page.extract_text() or "" for page in reader.pages)


def _decode(data: bytes, kind: str) -> str:
    if kind == "pdf":
        return pdf_to_text(data)
    text = data.decode("utf-8", errors="replace")
    return html_to_text(text) if kind == "html" else text


def _kind_from_name(name: str) -> str:
    suffix = Path(name).suffix.lower()
    if suffix == ".pdf":
        return "pdf"
    if suffix in (".html", ".htm"):
        return "html"
    return "text"


def fetch(url: str) -> tuple[bytes, str]:
    """Download `url` and return (body, content type)."""
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"Only http(s) URLs are supported: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read(MAX_DOWNLOAD_BYTES + 1)
        ctype = resp.headers.get_content_type()
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise ValueError(f"Download exceeds {MAX_DOWNLOAD_BYTES // (1024 * 1024)} MB limit: {url}")
    return data, ctype


def bytes_to_text(data: bytes, name: str = "", ctype: str = "") -> str:
    """Plain text from downloaded or stored bytes (PDF, HTML or text)."""
    if ctype == "application/pdf" or data[:5] == b"%PDF-":
        kind = "pdf"
    elif "html" in ctype:
        kind = "html"
    else:
        kind = _kind_from_name(name.split("?", 1)[0])
    return _decode(data, kind)


def load_url(url: str) -> str:
    data, ctype = fetch(url)
    return bytes_to_text(data, url, ctype)


def load_file(path: str | Path) -> str:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"No such file: {path}")
    data = path.read_bytes()
    kind = "pdf" if data[:5] == b"%PDF-" else _kind_from_name(path.name)
    return _decode(data, kind)


def load(source: str) -> str:
    """Load text from a URL or local path."""
    if source.lower().startswith(("http://", "https://")):
        return load_url(source)
    return load_file(source)
