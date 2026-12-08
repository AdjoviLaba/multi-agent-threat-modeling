#!/usr/bin/env python
"""Evaluate candidate matching rules against the researcher's labels on the adjudication sheets.

    python experiments/pilot-acse-eval/evaluate_matcher.py results/<run> [results/<run2> ...] [--judge] [--judge-sample N]

Reads results/<run>/analysis/candidate_pairs_for_adjudication.csv (the label column may be partly empty: only labelled
rows are used for agreement). For each labelled pair it reports:
  - embedding cosine threshold sweep: accuracy and Cohen's kappa of "cosine >= t" vs the human label
  - with --judge: the LLM judge's verdict (cached in results/<run>/analysis/judge_cache.json), its 3-class agreement
    with the human label, and kappa for the binary "match" decision
With --judge-sample N and no labels yet, it only runs the judge on the N first pairs of each run as a smoke test.
Writes results/<run>/analysis/matcher_evaluation.<judge version>.json. Never touches metrics.json.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from dotenv import load_dotenv  # noqa: E402
load_dotenv(ROOT / ".env")

from tmexp.acse_eval import load_scenario  # noqa: E402
from tmexp.baselines.stride_gpt_quick import extract_threats  # noqa: E402
from tmexp.judge import JudgeConfig, LLMJudge  # noqa: E402
from tmexp.schema import normalise_threat, parse_model_output  # noqa: E402

LABEL_COL = "human_label (same threat? yes/partial/no)"


def kappa(a: list[str], b: list[str]) -> float | None:
    """Cohen's kappa for two label sequences."""
    n = len(a)
    if n == 0:
        return None
    po = sum(1 for x, y in zip(a, b) if x == y) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(a) | set(b)) / (n * n)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


def gen_threats_of(run: Path, scenario: str) -> dict[str, dict]:
    rec = json.load(open(run / "raw" / f"{scenario}.json"))
    if "merged_threats" in rec:
        gen = rec["merged_threats"]
    elif isinstance(rec.get("threats"), list):          # ReAct and multi-agent records store the final threat list directly
        gen = rec["threats"]
    elif "completion" in rec:
        gen, _ = parse_model_output(rec["completion"]["text"]) if not rec["completion"].get("error") else ([], None)
    else:
        gen = extract_threats(rec.get("report") or {})
    out: dict[str, dict] = {}
    for i, t in enumerate(gen):
        tid = normalise_threat(t, i).id
        while tid in out:                               # merged self-consistency clusters can repeat a sample's id: keep both threats
            tid += "_dup"
        out[tid] = t
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+", type=Path)
    ap.add_argument("--judge", action="store_true", help="also run the LLM judge on the labelled pairs")
    ap.add_argument("--judge-sample", type=int, default=0, help="smoke test: judge the first N pairs per run even without labels")
    ap.add_argument("--judge-model", default=None)
    ap.add_argument("--judge-provider", default=None)
    ap.add_argument("--judge-version", default=None, help="label for a judge variant (e.g. another model); names the output file")
    ap.add_argument("--judge-max-tokens", type=int, default=None, help="output cap for the judge; thinking models (Kimi-K2.6, gpt-5-mini) need >= 3000 or the verdict is cut off")
    ap.add_argument("--sheet", default="candidate_pairs_for_adjudication.csv",
                    help="sheet file in <run>/analysis (candidate_pairs_adjudicated.csv for model labels)")
    ap.add_argument("--label-col", default=LABEL_COL, help="column holding the reference labels (model_label for the model adjudicator)")
    a = ap.parse_args()
    LABEL = a.label_col

    jcfg = JudgeConfig(**{k: v for k, v in (("model", a.judge_model), ("provider", a.judge_provider), ("version", a.judge_version), ("max_tokens", a.judge_max_tokens)) if v})
    for run in a.runs:
        sheet = run / "analysis" / a.sheet
        rows = list(csv.DictReader(open(sheet)))
        labelled = [r for r in rows if r.get(LABEL, "").strip().lower() in ("yes", "partial", "no")]
        print(f"{run.name}: {len(rows)} candidate pairs, {len(labelled)} labelled")
        out = {"run": run.name, "n_pairs": len(rows), "n_labelled": len(labelled),
               "label_source": {"sheet": a.sheet, "column": LABEL, "human": LABEL == LABEL_COL}}

        if labelled:
            human = [r[LABEL].strip().lower() for r in labelled]
            human_bin = ["match" if h == "yes" else "no" for h in human]
            sweep = {}
            for t in (0.80, 0.82, 0.84, 0.86, 0.88, 0.90, 0.92):
                pred = ["match" if float(r["cosine"]) >= t else "no" for r in labelled]
                sweep[str(t)] = {"accuracy": sum(p == h for p, h in zip(pred, human_bin)) / len(human_bin), "kappa": kappa(pred, human_bin)}
            out["label_distribution"] = dict(Counter(human))
            out["embedding_threshold_sweep"] = sweep
            best = max(sweep.items(), key=lambda kv: kv[1]["kappa"] or -1)
            print(f"  embedding: best threshold {best[0]} kappa={best[1]['kappa']:.2f} acc={best[1]['accuracy']:.2f}")

        targets = labelled if (a.judge and labelled) else rows[: a.judge_sample] if a.judge_sample else []
        if targets:
            judge = LLMJudge(jcfg, run / "analysis" / "judge_cache.json")
            verdicts, errors = [], 0
            cache: dict[str, dict[str, dict]] = {}
            for r in targets:
                sc = r["scenario"]
                if sc not in cache:
                    cache[sc] = gen_threats_of(run, sc)
                ref = next(t for i, t in enumerate(load_scenario(sc).threats) if normalise_threat(t, i).id == r["ref_id"])
                gen = cache[sc].get(r["gen_id"])
                if gen is None:
                    verdicts.append({"ref_id": r["ref_id"], "gen_id": r["gen_id"], "verdict": None, "error": "generated threat not found"}); errors += 1
                    continue
                v = judge.judge(ref, gen)
                verdicts.append({"scenario": sc, "ref_id": r["ref_id"], "gen_id": r["gen_id"], "cosine": r["cosine"],
                                 "human": r.get(LABEL, "").strip().lower() or None, **{k: v.get(k) for k in ("verdict", "reason", "error", "cached")}})
                errors += v.get("verdict") is None
                print(f"  judge {sc[:28]:28s} {r['ref_id']:>10s} vs {r['gen_id']:<10s} cos={r['cosine']} -> {v.get('verdict')}  {(v.get('reason') or v.get('error') or '')[:90]}")
            out["judge"] = {"config": judge.to_dict(), "requests": judge.requests, "errors": errors, "verdicts": verdicts}
            scored = [v for v in verdicts if v.get("human") and v.get("verdict")]
            if scored:
                h3 = [v["human"] for v in scored]; j3 = [v["verdict"] for v in scored]
                hb = ["match" if x == "yes" else "no" for x in h3]; jb = ["match" if judge.is_match(x) else "no" for x in j3]
                out["judge"]["agreement"] = {"n": len(scored), "exact_3class": sum(x == y for x, y in zip(h3, j3)) / len(scored),
                                             "kappa_3class": kappa(h3, j3), "kappa_binary": kappa(hb, jb),
                                             "confusion": dict(Counter(f"human={x}/judge={y}" for x, y in zip(h3, j3)))}
                print(f"  judge agreement: n={len(scored)} exact={out['judge']['agreement']['exact_3class']:.2f} kappa3={out['judge']['agreement']['kappa_3class']:.2f} kappa_bin={out['judge']['agreement']['kappa_binary']:.2f}")
        (run / "analysis" / f"matcher_evaluation.{jcfg.version}{'' if LABEL == LABEL_COL else '.vs-' + LABEL}.json").write_text(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
