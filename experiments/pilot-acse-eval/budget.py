"""Spend tracker for the gpt-6-sol runs. Sums tokens over results/*acse-eval-gpt6sol*/metrics.json and prices them.

Price assumption (2026-11-27, aggregator listings, not an official Microsoft page): $2.00 per 1M input and $10.00 per 1M
output tokens (Global Standard). STRIDE-GPT runs report no token counts; they are estimated at the single-prompt
per-scenario mean times STRIDE_GPT_FACTOR. Exit code 1 when the estimate exceeds --limit (driver stops).
"""
from __future__ import annotations

import argparse, glob, json, statistics, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PRICE_IN, PRICE_OUT = 2.00, 10.00          # USD per 1M tokens
STRIDE_GPT_FACTOR = 1.5                    # several worker calls per scenario


def main() -> int:
    ap = argparse.ArgumentParser(); ap.add_argument("--limit", type=float, default=200.0); ap.add_argument("--pattern", default="*acse-eval-gpt6sol*")
    a = ap.parse_args()
    rows, sp = [], []
    for mf in sorted(glob.glob(str(ROOT / "results" / a.pattern / "metrics.json"))):
        m = json.load(open(mf)); d = Path(mf).parent
        n = len(glob.glob(str(d / "raw" / "*.json"))) or 1
        t = m.get("tokens") or {}
        rows.append((d.name, n, t.get("input"), t.get("output")))
        if "single-prompt" in d.name and t:
            sp.append((t["input"] / n, t["output"] / n))
    sp_in, sp_out = (statistics.mean(x[0] for x in sp), statistics.mean(x[1] for x in sp)) if sp else (7000, 11000)
    total_in = total_out = 0.0; est = 0
    for name, n, i, o in rows:
        if i is None:
            i, o = sp_in * STRIDE_GPT_FACTOR * n, sp_out * STRIDE_GPT_FACTOR * n; est += 1
        total_in += i; total_out += o
        print(f"  {name:70s} scenarios={n:3d} in={i:>10,.0f} out={o:>9,.0f}{'  (estimated)' if name.count('stride-gpt') else ''}")
    cost = total_in / 1e6 * PRICE_IN + total_out / 1e6 * PRICE_OUT
    print(f"TOTAL in={total_in:,.0f} out={total_out:,.0f} -> ${cost:,.2f} at ${PRICE_IN}/${PRICE_OUT} per 1M ({est} run(s) estimated); limit ${a.limit:,.2f}")
    return 1 if cost > a.limit else 0


if __name__ == "__main__":
    sys.exit(main())
