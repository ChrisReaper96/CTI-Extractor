"""Benchmark the extractor on frozen CISA advisories against their STIX ground truth.

Usage:  python benchmarks/run_benchmark.py LABEL [CORPUS_DIR]   (default corpus: cisa)
Writes benchmarks/results/LABEL.json and prints micro-averaged precision/recall.
Advisory pages are snapshots (benchmarks/cisa/*.html) so runs stay comparable.
"""

from __future__ import annotations

import json
import sys
import time
from collections import defaultdict
from pathlib import Path

from cti_extractor.evaluate import SCORED_TYPES, load_ground_truth, score
from cti_extractor.extractor import extract
from cti_extractor.ingest import load_file

HERE = Path(__file__).parent
CORPUS = HERE / (sys.argv[2] if len(sys.argv) > 2 else "cisa")


def _fmt(x: float | None) -> str:
    return "  -  " if x is None else f"{x:5.1%}"


def main(label: str) -> None:
    per_advisory = {}
    totals: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])  # tp, fp, fn, fn not in text
    started = time.perf_counter()

    for page in sorted(CORPUS.glob("*.html")):
        adv = page.stem
        text = load_file(page)
        report = extract(text, source=adv)
        entry = {
            "indicators": len(report.indicators),
            "techniques": len(report.techniques),
            "entities": [f"{e.type}:{e.name}" for e in report.entities],
            "domains": [i.value for i in report.indicators if i.type == "domain"],
        }
        truth_file = CORPUS / f"{adv}.stix.json"
        if truth_file.exists():
            scores = score(report, load_ground_truth(truth_file), text=text)
            entry["scores"] = [s.to_dict() for s in scores]
            for s in scores:
                t = totals[s.type]
                t[0] += s.true_positives
                t[1] += s.false_positives
                t[2] += s.false_negatives
                t[3] += s.not_in_text
        per_advisory[adv] = entry

    elapsed = time.perf_counter() - started
    summary = {}
    print(f"\n{label}: {len(per_advisory)} advisories, {elapsed:.2f}s (offline, frozen pages)\n")
    print(f"{'type':<10} {'TP':>4} {'FP':>4} {'FN':>4}  precision  recall  in-text recall")
    for kind in SCORED_TYPES:
        if kind not in totals:
            continue
        tp, fp, fn, absent = totals[kind]
        p = tp / (tp + fp) if tp + fp else None
        r = tp / (tp + fn) if tp + fn else None
        tr = tp / (tp + fn - absent) if tp + fn - absent else None
        summary[kind] = {"tp": tp, "fp": fp, "fn": fn, "fn_not_in_text": absent,
                         "precision": p, "recall": r, "text_recall": tr}
        print(f"{kind:<10} {tp:>4} {fp:>4} {fn:>4}    {_fmt(p)}    {_fmt(r)}      {_fmt(tr)}")

    ioc = [summary[k] for k in summary if k not in ("cve", "technique")]
    tp, fp, fn, absent = (sum(s[x] for s in ioc) for x in ("tp", "fp", "fn", "fn_not_in_text"))
    summary["all_iocs"] = {"tp": tp, "fp": fp, "fn": fn, "fn_not_in_text": absent,
                           "precision": tp / (tp + fp) if tp + fp else None,
                           "recall": tp / (tp + fn) if tp + fn else None,
                           "text_recall": tp / (tp + fn - absent) if tp + fn - absent else None}
    a = summary["all_iocs"]
    print(f"{'ALL IOCs':<10} {tp:>4} {fp:>4} {fn:>4}    {_fmt(a['precision'])}    {_fmt(a['recall'])}"
          f"      {_fmt(a['text_recall'])}")

    out = HERE / "results" / f"{label}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"label": label, "seconds": elapsed, "summary": summary,
                               "advisories": per_advisory}, indent=2), encoding="utf-8")
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "run")
