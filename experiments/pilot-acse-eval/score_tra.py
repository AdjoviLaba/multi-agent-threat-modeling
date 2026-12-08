#!/usr/bin/env python
"""Offline adequacy scoring (DRAFT TRA) of any run folder with a separate judge model.

    python experiments/pilot-acse-eval/score_tra.py results/<run> [results/<run2> ...] [--model gemini-3.5-flash-lite] [--limit-threats N]

Works on single-prompt, STRIDE-GPT, advanced-prompting and multi-agent runs (threats are read the same way as rescore.py).
Writes results/<run>/metrics.adequacy-v1-draft.json and caches verdicts in results/<run>/analysis/adequacy_cache.json.
The TRA definition is a draft: nothing here is a reportable number yet.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from dotenv import load_dotenv  # noqa: E402
load_dotenv(ROOT / ".env")

from tmexp.agents.remediation import AdequacyChecker, AdequacyConfig, recommendations_of, tra_summary  # noqa: E402
from tmexp.baselines.stride_gpt_quick import extract_threats  # noqa: E402
from tmexp.schema import parse_model_output  # noqa: E402


def threats_of(rec: dict) -> list[dict]:
    if "threats" in rec:                       # multi-agent run
        return rec["threats"]
    if "merged_threats" in rec:                # self-consistency
        return rec["merged_threats"]
    if "completion" in rec:
        if rec["completion"].get("error"):
            return []
        return parse_model_output(rec["completion"]["text"])[0]
    return extract_threats(rec.get("report") or {})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+", type=Path)
    ap.add_argument("--model", default=None)
    ap.add_argument("--provider", default=None)
    ap.add_argument("--limit-threats", type=int, default=None, help="judge at most N threats per scenario")
    a = ap.parse_args()
    cfg = AdequacyConfig(**{k: v for k, v in (("model", a.model), ("provider", a.provider)) if v})
    for run in a.runs:
        checker = AdequacyChecker(cfg, run / "analysis" / "adequacy_cache.json")
        per, all_v = {}, []
        for f in sorted((run / "raw").glob("*.json")):
            if f.name.endswith(".graph.json"):
                continue
            rec = json.load(open(f)); name = rec.get("scenario") or f.stem
            ts = threats_of(rec)[: a.limit_threats]
            vs = []
            for t in ts:
                v = checker.check(t)
                vs.append({"threat": t.get("threatName") or t.get("name") or t.get("Scenario", "")[:80], "n_recommendations": len(recommendations_of(t)),
                           **{k: v.get(k) for k in ("verdict", "reason", "missing", "concrete", "error", "cached")}})
            per[name] = {"summary": tra_summary(vs), "verdicts": vs}
            all_v += vs
            print(f"  {name:40s} threats={len(ts):2d} {per[name]['summary']['counts']}")
        out = {"adequacy": checker.to_dict(), "overall": tra_summary(all_v), "judge_requests": checker.requests, "per_scenario": per}
        (run / f"metrics.{cfg.version}.json").write_text(json.dumps(out, indent=1))
        o = out["overall"]
        print(f"{run.name}: judged {o['n_judged']}/{o['n_threats']} | counts {o['counts']} | DRAFT TRA={o['tra']:.2f} TRA_half={o['tra_half']:.2f} | judge requests {checker.requests}" if o["n_judged"] else f"{run.name}: nothing judged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
