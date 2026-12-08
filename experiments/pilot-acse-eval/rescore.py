#!/usr/bin/env python
"""Re-score an existing run folder from its raw outputs (no LLM calls; embeddings are cached per run).

    python experiments/pilot-acse-eval/rescore.py results/<run> [--threshold 0.75]

Writes results/<run>/metrics.embed-v0.1-draft.json and analysis/candidate_pairs_for_adjudication.csv.
The original metrics.json is never touched.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from dotenv import load_dotenv  # noqa: E402
load_dotenv(ROOT / ".env")

from tmexp.acse_eval import load_scenario  # noqa: E402
from tmexp.baselines.stride_gpt_quick import extract_threats  # noqa: E402
from tmexp.embed import GeminiEmbedder, cosine  # noqa: E402
from tmexp.schema import normalise_threat, parse_model_output  # noqa: E402
from tmexp.scoring import EmbeddingMatchConfig, embed_text, threat_level_metrics_embedding  # noqa: E402


def generated_threats(rec: dict) -> tuple[list[dict], str | None]:
    if "completion" in rec:                      # single-prompt run
        if rec["completion"].get("error"):
            return [], rec["completion"]["error"]
        return parse_model_output(rec["completion"]["text"])
    if rec.get("report"):                        # stride-gpt run
        return extract_threats(rec["report"]), None
    return [], f"stride-gpt rc={rec.get('returncode')}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("run", type=Path)
    ap.add_argument("--threshold", type=float, default=0.75)
    a = ap.parse_args()
    cfg = EmbeddingMatchConfig(threshold=a.threshold)
    emb = GeminiEmbedder(a.run / "analysis" / "embeddings_cache.json", model=cfg.embedding_model, dims=cfg.dims)
    per, rows, parse_notes = {}, [], {}
    for f in sorted((a.run / "raw").glob("*.json")):
        rec = json.load(open(f)); name = rec.get("scenario") or f.stem
        gen, err = generated_threats(rec); parse_notes[name] = err
        sc = load_scenario(name)
        G = [normalise_threat(t, i) for i, t in enumerate(gen)]; R = [normalise_threat(t, i) for i, t in enumerate(sc.threats)]
        if not G:
            per[name] = {"n_generated": 0, "n_reference": len(R), "error": err}
            continue
        vg = emb.embed([embed_text(g) for g in G]); vr = emb.embed([embed_text(r) for r in R])
        sim = [[cosine(u, v) for v in vr] for u in vg]; gsim = [[cosine(u, v) for v in vg] for u in vg]
        m = threat_level_metrics_embedding(gen, sc.threats, sim, gsim, cfg); m["parse_note"] = err
        per[name] = m
        for ri, r in enumerate(R):
            for rank, gi in enumerate(sorted(range(len(G)), key=lambda gi: -sim[gi][ri])[:3], 1):
                g = G[gi]
                rows.append({"scenario": name, "ref_id": r.id, "ref_name": r.name, "ref_stride": "|".join(r.stride), "rank": rank,
                             "gen_id": g.id, "gen_name": g.name, "gen_stride": "|".join(g.stride), "cosine": round(sim[gi][ri], 3),
                             "stride_overlap": int(bool(set(g.stride) & set(r.stride))), "ref_text": embed_text(r)[:400], "gen_text": embed_text(g)[:400],
                             "human_label (same threat? yes/partial/no)": ""})
    scored = [m for m in per.values() if "one_to_one" in m]

    def agg(get):
        v = [get(m) for m in scored]
        return {"mean": statistics.mean(v), "stdev": statistics.pstdev(v) if len(v) > 1 else 0.0} if v else None

    sweep = {}
    for th in (0.65, 0.70, 0.75, 0.80, 0.85):
        c2 = EmbeddingMatchConfig(threshold=th); rec_vals = []; prec_vals = []
        for name, m in per.items():
            if "one_to_one" not in m:
                continue
            best = m["best_cosine_per_reference"]
            rec_vals.append(sum(1 for b in best if b >= th) / len(best))
        sweep[th] = {"any_match_recall_mean": statistics.mean(rec_vals) if rec_vals else None}
    out = {"matcher": cfg.__dict__, "n_scenarios_scored": len(scored), "n_scenarios_total": len(per),
           "parse_notes": {k: v for k, v in parse_notes.items() if v},
           "one_to_one": {k: agg(lambda m, k=k: m["one_to_one"][k]) for k in ("precision", "recall", "f1")},
           "any_match": {k: agg(lambda m, k=k: m["any_match"][k]) for k in ("precision", "recall")},
           "redundancy": agg(lambda m: m["redundancy"]),
           "best_cosine_per_reference_all": sorted(round(x, 3) for m in scored for x in m["best_cosine_per_reference"]),
           "threshold_sweep_any_match_recall": sweep,
           "embedding_requests_this_call": emb.requests,
           "per_scenario": per}
    (a.run / f"metrics.{cfg.version}.json").write_text(json.dumps(out, indent=1))
    if rows:
        with open(a.run / "analysis" / "candidate_pairs_for_adjudication.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
    print(f"{a.run.name}: scored {len(scored)}/{len(per)} scenarios | embedding requests: {emb.requests}")
    print(" one_to_one:", {k: round(v["mean"], 3) for k, v in out["one_to_one"].items() if v})
    print(" any_match :", {k: round(v["mean"], 3) for k, v in out["any_match"].items() if v}, "| redundancy:", round(out["redundancy"]["mean"], 3) if out["redundancy"] else None)
    b = out["best_cosine_per_reference_all"]; n = len(b)
    print(f" best cosine per reference: min={b[0]} p25={b[n//4]} median={b[n//2]} p75={b[3*n//4]} max={b[-1]}")
    print(" any-match recall by threshold:", {k: round(v["any_match_recall_mean"], 2) for k, v in sweep.items()})
    return 0


if __name__ == "__main__":
    sys.exit(main())
