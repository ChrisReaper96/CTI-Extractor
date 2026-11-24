import csv
import io
import json
from pathlib import Path

from cti_extractor import extract
from cti_extractor.cli import main
from cti_extractor.ingest import html_to_text
from cti_extractor.output import to_csv, to_markdown

SAMPLE = Path(__file__).parent / "fixtures" / "sample_report.txt"


def test_sample_report_end_to_end():
    report = extract(SAMPLE.read_text(encoding="utf-8"), source=SAMPLE.name)
    iocs = {(i.type, i.value) for i in report.indicators}
    assert ("url", "https://invite-portal.com/agenda/download.php?id=7731") in iocs
    assert ("ipv4", "185.220.101.47") in iocs
    assert ("domain", "update-cdn.net") in iocs
    assert ("email", "diplomat-office@mail-gov.eu") in iocs
    assert ("cve", "CVE-2023-38831") in iocs
    assert not any(v in ("agenda.zip", "report.pdf", "setup.exe") for _, v in iocs)

    techniques = {t.id for t in report.techniques}
    assert {"T1059.001", "T1053.005", "T1003"} <= techniques

    entities = {e.id for e in report.entities}
    assert {"G0016", "S0154", "S0002", "S0552"} <= entities  # APT29, Cobalt Strike, Mimikatz, AdFind
    assert "G0091" not in entities  # lowercase "silence" must not match the Silence group


def test_html_strips_scripts():
    html = "<html><head><title>x</title></head><body><script>var a='1.1.1.1'</script><p>8.8.8.8</p></body></html>"
    text = html_to_text(html)
    assert "8.8.8.8" in text and "1.1.1.1" not in text


def test_csv_and_markdown_render():
    report = extract("APT29 used T1566 against 8.8.8.8")
    rows = list(csv.reader(io.StringIO(to_csv(report))))
    assert rows[0][0] == "category" and len(rows) == 4
    md = to_markdown(report, obsidian=True)
    assert "[[T1566 — Phishing\\|Phishing]]" in md


def test_cli_json(tmp_path, capsys):
    assert main(["extract", str(SAMPLE)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["source"] == str(SAMPLE)


def test_cli_multiple_sources_to_dir(tmp_path):
    second = tmp_path / "other.txt"
    second.write_text("T1566 8.8.8.8", encoding="utf-8")
    out = tmp_path / "out"
    assert main(["extract", str(SAMPLE), str(second), "-f", "md", "-o", str(out)]) == 0
    assert {p.name for p in out.iterdir()} == {"sample_report.md", "other.md"}


def test_cli_missing_file_reports_error(capsys):
    assert main(["extract", "does-not-exist.txt"]) == 1
    assert "No such file" in capsys.readouterr().err
