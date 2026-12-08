"""Re-score any run folder with the LLM-judge matching rule (judge-rule-v1-draft, decision 2026-11-27).

    python experiments/pilot-acse-eval/rescore_judge.py results/<run> [results/<run> ...]

Per scenario: generated threats are read from raw/<scenario>.json (single prompt, STRIDE-GPT, advanced prompting, ReAct or
multi-agent record), candidate pairs are selected with cached Gemini embeddings (top-k per side plus a cosine floor), each
candidate is judged by judge-v1-draft (verdicts cached in analysis/judge_cache.json, shared with evaluate_matcher.py), and
threat_level_metrics_judge applies the rule. Writes metrics.<rule version>.json next to the untouched metrics.json and
analysis/judge_pairs.csv with every judged pair. Never spends a judge call twice on the same pair.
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
from tmexp.embed import GeminiEmbedder, make_embedder, cosine  # noqa: E402
from tmexp.judge import JudgeConfig, LLMJudge  # noqa: E402
from tmexp.schema import normalise_threat  # noqa: E402
from tmexp.scoring import EmbeddingMatchConfig, JudgeMatchConfig, embed_text, threat_level_metrics_judge  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evaluate_matcher import gen_threats_of  # noqa: E402


def candidate_pairs(sim: list[list[float]], cfg: JudgeMatchConfig) -> set[tuple[int, int]]:
    nG, nR = len(sim), len(sim[0]) if sim else 0
    cands: set[tuple[int, int]] = set()
    for ri in range(nR):
        for gi in sorted(range(nG), key=lambda g: -sim[g][ri])[: cfg.top_per_reference]:
            cands.add((gi, ri))
    for gi in range(nG):
        for ri in sorted(range(nR), key=lambda r: -sim[gi][r])[: cfg.top_per_generated]:
            cands.add((gi, ri))
    cands.update((gi, ri) for gi in range(nG) for ri in range(nR) if sim[gi][ri] >= cfg.cosine_floor)
    return cands


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+", type=Path)
    ap.add_argument("--judge-model", default=None); ap.add_argument("--judge-provider", default=None)
    ap.add_argument("--judge-version", default=None, help="label for a judge variant (e.g. another model); names the output file")
    ap.add_argument("--judge-max-tokens", type=int, default=None, help="output cap for the judge; thinking models (Kimi-K2.6, gpt-5-mini) need >= 3000 or the verdict is cut off")
    ap.add_argument("--top-ref", type=int, default=JudgeMatchConfig.top_per_reference)
    ap.add_argument("--top-gen", type=int, default=JudgeMatchConfig.top_per_generated)
    ap.add_argument("--floor", type=float, default=JudgeMatchConfig.cosine_floor)
    ap.add_argument("--embed-provider", default="gemini", help="gemini | azure-openai (prefilter embeddings only)")
    ap.add_argument("--all-pairs", action="store_true", help="judge every reference x generated pair; no embedding prefilter (rule label judge-rule-v1-draft-allpairs)")
    ap.add_argument("--embed-model", default=None, help="embedding model/deployment; default per provider")
    ap.add_argument("--max-judge-calls", type=int, default=0, help="stop judging (treat the rest as no) after N fresh calls; 0 = no cap")
    a = ap.parse_args()
    jcfg = JudgeConfig(**{k: v for k, v in (("model", a.judge_model), ("provider", a.judge_provider), ("version", a.judge_version), ("max_tokens", a.judge_max_tokens)) if v})
    cfg = JudgeMatchConfig(judge_version=jcfg.version, top_per_reference=a.top_ref, top_per_generated=a.top_gen, cosine_floor=a.floor)
    if a.all_pairs:   # 2026-11-27: exhaustive judging; the Gemini embedding quota ran out and text-embedding-3-small does not separate matches (binary kappa <= 0.31)
        cfg = JudgeMatchConfig(version=JudgeMatchConfig.version + "-allpairs", judge_version=jcfg.version, top_per_reference=0, top_per_generated=0, cosine_floor=None)
    ecfg = EmbeddingMatchConfig()

    for run in a.runs:
        emb = None if a.all_pairs else make_embedder(a.embed_provider, run / "analysis" / "embeddings_cache.json", model=a.embed_model, dims=ecfg.dims)
        judge = LLMJudge(jcfg, run / "analysis" / "judge_cache.json")
        per, rows, fresh_before = {}, [], judge.requests
        for f in sorted((run / "raw").glob("*.json")):
            if f.name.endswith(".graph.json"):          # multi-agent runs store the system graph next to the scenario record
                continue
            rec = json.load(open(f)); name = rec.get("scenario") or f.stem
            try:
                gens = list(gen_threats_of(run, name).values())
            except Exception as e:  # noqa: BLE001
                per[name] = {"error": f"cannot read generated threats: {e}"}; continue
            sc = load_scenario(name); refs = sc.threats
            G = [normalise_threat(t, i) for i, t in enumerate(gens)]; R = [normalise_threat(t, i) for i, t in enumerate(refs)]
            if not G:
                per[name] = dict(threat_level_metrics_judge([], refs, {}, cfg, 0), error="no generated threats"); continue
            if a.all_pairs:
                sim = [[0.0] * len(R) for _ in G]
                cands = {(gi, ri) for gi in range(len(G)) for ri in range(len(R))}
            else:
                vg = emb.embed([embed_text(g) for g in G]); vr = emb.embed([embed_text(r) for r in R])
                sim = [[cosine(u, v) for v in vr] for u in vg]
                cands = candidate_pairs(sim, cfg)
            verdicts: dict[tuple[int, int], str | None] = {}
            capped = 0
            for gi, ri in sorted(cands, key=lambda p: -sim[p[0]][p[1]]):
                if a.max_judge_calls and judge.requests - fresh_before >= a.max_judge_calls:
                    capped += 1; continue
                v = judge.judge(refs[ri], gens[gi])
                verdicts[(gi, ri)] = v.get("verdict")
                rows.append({"scenario": name, "ref_id": R[ri].id, "ref_name": R[ri].name, "gen_id": G[gi].id, "gen_name": G[gi].name,
                             "cosine": None if a.all_pairs else round(sim[gi][ri], 3), "verdict": v.get("verdict"), "reason": v.get("reason") or v.get("error"), "cached": v.get("cached")})
            m = threat_level_metrics_judge(gens, refs, verdicts, cfg, n_judged=len(verdicts))
            m["n_candidate_pairs"] = len(cands); m["n_all_pairs"] = len(G) * len(R); m["judge_calls_capped"] = capped
            m["verdict_errors"] = sum(1 for v in verdicts.values() if v is None)
            per[name] = m
            print(f"  {name[:34]:34s} gen={len(G):3d} ref={len(R):2d} judged={len(verdicts):3d}/{len(G)*len(R):3d} "
                  f"P={m['precision']:.2f} R={m['recall']:.2f} F1={m['f1']:.2f} partial(g/r)={m['generated']['partial']}/{m['reference']['partially_covered']} FP={m['false_positives']}")

        scored = [m for m in per.values() if "precision" in m and m.get("n_generated")]
        def agg(key):
            xs = [m[key] for m in scored]
            return {"mean": statistics.mean(xs), "stdev": statistics.stdev(xs) if len(xs) > 1 else 0.0, "n": len(xs)} if xs else None
        out = {"run": run.name, "rule": cfg.__dict__, "judge": judge.to_dict(),
               "embedding": ({"provider": None, "role": "none: every reference x generated pair judged"} if a.all_pairs else
                             {"provider": a.embed_provider, "model": emb.model, "dims": emb.dims, "role": "candidate prefilter only"}),
               "n_scenarios": len(per), "n_scored": len(scored),
               "fresh_judge_calls": judge.requests - fresh_before,
               "aggregate": {k: agg(k) for k in ("precision", "recall", "recall_excluding_partial", "f1", "false_positives")},
               "aggregate_sensitivity_partial_half": {k: {"mean": statistics.mean(m["sensitivity_partial_half"][k] for m in scored)} for k in ("precision", "recall", "f1")} if scored else None,
               "aggregate_one_to_one": {k: {"mean": statistics.mean(m["one_to_one"][k] for m in scored)} for k in ("precision", "recall", "f1")} if scored else None,
               "verdict_distribution": dict(Counter(r["verdict"] for r in rows)),
               "per_scenario": per}
        (run / f"metrics.{cfg.version}.json").write_text(json.dumps(out, indent=1))
        (run / "analysis").mkdir(parents=True, exist_ok=True)
        with open(run / "analysis" / "judge_pairs.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=["scenario", "ref_id", "ref_name", "gen_id", "gen_name", "cosine", "verdict", "reason", "cached"]); w.writeheader(); w.writerows(rows)
        ag = out["aggregate"]
        print(f"{run.name}: {len(scored)} scenarios scored, {out['fresh_judge_calls']} fresh judge calls, verdicts {out['verdict_distribution']}")
        if ag["precision"]:
            print(f"  P={ag['precision']['mean']:.2f} R={ag['recall']['mean']:.2f} (excl. partial {ag['recall_excluding_partial']['mean']:.2f}) F1={ag['f1']['mean']:.2f} FP/scenario={ag['false_positives']['mean']:.1f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
