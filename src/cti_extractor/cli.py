"""Command-line interface: `cti-extract`."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cti_extractor import __version__
from cti_extractor.attack_data import update_data
from cti_extractor.extractor import extract
from cti_extractor.ingest import load
from cti_extractor.output import FORMATS, to_markdown


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cti-extract",
        description="Extract IOCs, ATT&CK techniques, threat actors and malware from CTI reports.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser("extract", help="Extract from files, URLs or stdin ('-')")
    run.add_argument("sources", nargs="+", help="File paths, http(s) URLs, or '-' for stdin")
    run.add_argument("-f", "--format", choices=sorted(FORMATS), default="json")
    run.add_argument("-o", "--output", help="Write to this file (or directory, for multiple sources)")
    run.add_argument("--no-private", action="store_true", help="Drop private/reserved IP addresses")
    run.add_argument("--keep-references", action="store_true",
                     help="Keep domains/URLs/emails that look like citations or contacts (marked 'reference')")
    run.add_argument("--ids-only", action="store_true", help="Only detect explicit technique IDs (T1234), not names")
    run.add_argument("--obsidian", action="store_true", help="Markdown: link techniques as [[T1234 — Name]]")

    sub.add_parser("update-data", help="Re-download MITRE ATT&CK and the IANA TLD list")
    return parser


def _render(report, fmt: str, obsidian: bool) -> str:
    if fmt == "md":
        return to_markdown(report, obsidian=obsidian)
    return FORMATS[fmt](report)


def _run_extract(args: argparse.Namespace) -> int:
    multiple = len(args.sources) > 1
    out_dir = Path(args.output) if args.output and multiple else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)

    status = 0
    for source in args.sources:
        try:
            text = sys.stdin.read() if source == "-" else load(source)
        except Exception as exc:  # report and continue with the next source
            print(f"error: {source}: {exc}", file=sys.stderr)
            status = 1
            continue

        report = extract(
            text,
            source="<stdin>" if source == "-" else source,
            include_private=not args.no_private,
            match_technique_names=not args.ids_only,
            include_references=args.keep_references,
        )
        rendered = _render(report, args.format, args.obsidian)

        if out_dir:
            stem = Path(source.split("?", 1)[0].rstrip("/")).stem or "report"
            target = out_dir / f"{stem}.{args.format}"
            target.write_text(rendered, encoding="utf-8")
            print(f"wrote {target}", file=sys.stderr)
        elif args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
            print(f"wrote {args.output}", file=sys.stderr)
        else:
            sys.stdout.write(rendered + ("\n" if not rendered.endswith("\n") else ""))
    return status


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles default to cp1252
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "extract":
        return _run_extract(args)
    if args.command == "update-data":
        print(update_data())
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
