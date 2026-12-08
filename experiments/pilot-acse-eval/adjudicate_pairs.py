"""Model adjudication of the threat-matching sheets (stands in for the human labels).

The matching judge is calibrated the matching rule against labels produced by a pinned adjudicator model instead of waiting for human labels.
This script reads results/<run>/analysis/candidate_pairs_for_adjudication.csv, shows each (reference, generated) pair in
full (the complete threat objects, not the truncated sheet text) to the adjudicator, and writes
results/<run>/analysis/candidate_pairs_adjudicated.csv with three added columns: model_label, model_reason, adjudicator.
The human_label column is copied unchanged (empty unless a human filled it) so the two sources can never be confused.

Reproducibility: versioned prompt (prompts/matcher/adjudicator_same_threat_v1.md), pinned model, verdicts cached on disk
keyed by (model, prompt sha, pair texts). The adjudicator must differ from the judge under evaluation in both prompt and
model; the script refuses to run otherwise.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from collections import Counter
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from dotenv import load_dotenv  # noqa: E402
load_dotenv(ROOT / ".env")

from tmexp.acse_eval import load_scenario  # noqa: E402
from tmexp.judge import JudgeConfig, LLMJudge  # noqa: E402
from tmexp.llm import make_provider  # noqa: E402
from tmexp.schema import normalise_threat  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evaluate_matcher import LABEL_COL, gen_threats_of  # noqa: E402

ADJUDICATOR = JudgeConfig(version="adjudicator-v1", prompt_file="prompts/matcher/adjudicator_same_threat_v1.md",
                          provider="anthropic", model="claude-opus-5-5", temperature=0.0, seed=42, max_tokens=4000)
EFFORT = "high"
SHEET_IN, SHEET_OUT = "candidate_pairs_for_adjudication.csv", "candidate_pairs_adjudicated.csv"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+", type=Path)
    ap.add_argument("--model", default=ADJUDICATOR.model)
    ap.add_argument("--provider", default=ADJUDICATOR.provider)
    ap.add_argument("--effort", default=EFFORT)
    ap.add_argument("--limit", type=int, default=0, help="smoke test: only the first N pairs per run")
    a = ap.parse_args()
    cfg = replace(ADJUDICATOR, model=a.model, provider=a.provider)
    judge_under_test = JudgeConfig()
    if cfg.model == judge_under_test.model or cfg.prompt_file == judge_under_test.prompt_file:
        print("refusing: the adjudicator must differ from the judge under evaluation in model and prompt"); return 2

    for run in a.runs:
        rows = list(csv.DictReader(open(run / "analysis" / SHEET_IN)))
        targets = rows[: a.limit] if a.limit else rows
        provider = make_provider(cfg.provider, model=cfg.model, effort=a.effort, max_tokens=cfg.max_tokens)
        adj = LLMJudge(cfg, run / "analysis" / "adjudicator_cache.json", provider=provider)
        print(f"{run.name}: {len(rows)} pairs, adjudicating {len(targets)} with {cfg.model} (effort {a.effort})")
        out_rows, errors, usage, t0 = [], 0, Counter(), time.time()
        gens: dict[str, dict[str, dict]] = {}
        for i, r in enumerate(targets, 1):
            sc = r["scenario"]
            if sc not in gens:
                gens[sc] = gen_threats_of(run, sc)
            ref = next(t for j, t in enumerate(load_scenario(sc).threats) if normalise_threat(t, j).id == r["ref_id"])
            gen = gens[sc].get(r["gen_id"])
            if gen is None:
                v = {"verdict": None, "reason": None, "error": "generated threat not found"}
            else:
                v = adj.judge(ref, gen)
                for k in ("input_tokens", "output_tokens"):
                    if v.get(k) and not v.get("cached"):
                        usage[k] += v[k]
            errors += v.get("verdict") is None
            out_rows.append({**r, "model_label": v.get("verdict") or "", "model_reason": (v.get("reason") or v.get("error") or "")[:500],
                             "adjudicator": f"{cfg.version}:{cfg.model}"})
            print(f"  [{i:3d}/{len(targets)}] {sc[:26]:26s} {r['ref_id']:>10s} vs {r['gen_id']:<10s} -> {str(v.get('verdict')):7s} {(v.get('reason') or v.get('error') or '')[:80]}")
        if not a.limit:
            with open(run / "analysis" / SHEET_OUT, "w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) + ["model_label", "model_reason", "adjudicator"])
                w.writeheader(); w.writerows(out_rows)
        summary = {"run": run.name, "adjudicator": dict(adj.to_dict(), effort=a.effort), "n_pairs": len(rows), "n_adjudicated": len(targets),
                   "errors": errors, "fresh_requests": adj.requests, "label_distribution": dict(Counter(r["model_label"] for r in out_rows)),
                   "fresh_usage": dict(usage), "wall_s": round(time.time() - t0, 1), "human_labels_present": sum(bool(r.get(LABEL_COL, "").strip()) for r in rows),
                   "output": SHEET_OUT if not a.limit else None}
        if not a.limit:
            (run / "analysis" / f"adjudication.{cfg.version}.json").write_text(json.dumps(summary, indent=1))
        print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
