# Benchmark

Scores the extractor against the STIX 2.1 bundles CISA publishes with its
#StopRansomware advisories. Pages are frozen snapshots so runs are comparable.

```
.venv\Scripts\python benchmarks\run_benchmark.py LABEL [cisa|heldout]
```

## Corpora

| Folder | Advisories | Role |
|---|---|---|
| `cisa/` | 5 (3 with STIX) | **Development set.** Errors here were inspected and fixed. |
| `heldout/` | 9 (all with STIX) | **Held-out set.** Downloaded after the fixes, run once, not tuned on. |

## Metrics

- **precision**: share of extracted values that are in the STIX bundle.
- **recall**: share of STIX values that were extracted.
- **in-text recall**: recall over STIX values that actually occur in the advisory text.
  Many hashes exist only in the STIX file, so plain recall mostly measures CISA's
  page/bundle mismatch; in-text recall measures the extractor.

Scoring rules: if a bundle has indicators, every IOC type is scored (a domain we
report that is not in the bundle is a false positive). CVEs and techniques are only
scored when the bundle has `vulnerability` / `attack-pattern` objects. Revoked
ATT&CK IDs in the ground truth are mapped to their current IDs.

## Results (2026-11-25, ATT&CK data as of the same date)

| Set | Version | IOC precision | IOC in-text recall | Technique precision | Technique in-text recall |
|---|---|---|---|---|---|
| Development | before | 50.3% | 100% | 50.0% | 100% |
| Development | after | 84.9% | 100% | 52.9% | 100% |
| **Held-out** | before | 55.3% | 99.2% | 67.6% | 98.6% |
| **Held-out** | after | **63.4%** | **99.4%** | **70.0%** | **100%** |

"before" = the initial commit's extraction code, scored by the same evaluator on the
same ATT&CK data. Full per-advisory detail is in `results/`.

## Caveats (read before quoting numbers)

1. **Precision is a lower bound.** The STIX bundles are not complete IOC lists. For
   example AA24-060A's bundle omits the 64 attacker contact emails in the text, and
   AA23-158A's omits 105 IPs listed in the advisory's own tables. Those count as false
   positives here although they are real IOCs. True precision is higher; measuring it
   needs manual adjudication.
2. **Technique precision is also a lower bound**: bundles omit techniques the text cites
   by explicit ID (e.g. T1078 in AA24-131A).
3. **The development-set gain is optimistic.** The benign-domain list was written after
   seeing those pages. The held-out gain (+7.9 points) is the honest estimate.
4. Two general fixes were made after the held-out run, found on LIVE advisories
   (not on the held-out set): `.onion` domains and DNS service labels such as
   `_msdcs`. The evaluator also now treats a CISA `url:value` without a scheme as a
   domain (CISA files bare hostnames there). Held-out moved 63.2% -> 63.4%.
5. CISA ground-truth errors seen so far: AA26-281A lists script filenames
   (`back.pl`, `bbscan.py`, `dirmap.py`) as domain IOCs. We count those as misses
   and do not edit the ground truth.
6. Known remaining errors (not fixed, to keep the held-out set clean): webmail
   provider domains taken from attacker emails (gmail.com, proton.me), 127.0.0.1
   counted as an IOC, and reference links in reports that never defang.
