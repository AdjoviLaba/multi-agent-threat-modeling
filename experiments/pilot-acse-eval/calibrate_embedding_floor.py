"""Derive the cosine floor of the judge prefilter for an embedding model from the adjudicated pairs.

Rule (same as for gemini-embedding-001 on 2026-11-27): floor = lowest cosine of a pair the adjudicator labelled "yes",
rounded to 2 decimals, so that no adjudicated true match would have been dropped by the prefilter. Also prints the
cosine distribution per label and the binary-kappa sweep, for the report. Usage:
  calibrate_embedding_floor.py --embed-provider azure-openai --embed-model text-embedding-3-small <run folders with analysis/candidate_pairs_adjudicated.csv>
"""
from __future__ import annotations

import argparse
import csv
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "src")); sys.path.insert(0, str(HERE))
from tmexp.acse_eval import load_scenario  # noqa: E402
from tmexp.embed import cosine, make_embedder  # noqa: E402
from tmexp.scoring import embed_text, normalise_threat  # noqa: E402
from evaluate_matcher import gen_threats_of, kappa  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+", type=Path)
    ap.add_argument("--embed-provider", default="azure-openai"); ap.add_argument("--embed-model", default=None)
    ap.add_argument("--label-col", default="model_label")
    a = ap.parse_args()
    rows = []
    for run in a.runs:
        emb = make_embedder(a.embed_provider, run / "analysis" / "embeddings_cache.json", model=a.embed_model)
        sheet = list(csv.DictReader(open(run / "analysis" / "candidate_pairs_adjudicated.csv")))
        gens: dict[str, dict] = {}
        for r in sheet:
            lab = r.get(a.label_col, "").strip().lower()
            if lab not in ("yes", "partial", "no"):
                continue
            sc = r["scenario"]
            if sc not in gens:
                gens[sc] = gen_threats_of(run, sc)
            ref = next(t for i, t in enumerate(load_scenario(sc).threats) if normalise_threat(t, i).id == r["ref_id"])
            gen = gens[sc].get(r["gen_id"])
            if gen is None:
                continue
            vr, vg = emb.embed([embed_text(normalise_threat(ref, 0)), embed_text(normalise_threat(gen, 0))])
            rows.append({"run": run.name, "label": lab, "cos": cosine(vr, vg), "gemini_cos": float(r["cosine"])})
        print(f"{run.name}: {len(sheet)} pairs, embedding requests {emb.requests}")
    for lab in ("yes", "partial", "no"):
        xs = sorted(x["cos"] for x in rows if x["label"] == lab)
        if xs:
            print(f"  {lab:8s} n={len(xs):3d} min={xs[0]:.3f} median={statistics.median(xs):.3f} max={xs[-1]:.3f}")
    yes = [x["cos"] for x in rows if x["label"] == "yes"]
    floor = (int(min(yes) * 100) / 100) if yes else None
    print(f"FLOOR (lowest adjudicated yes, rounded down to 2 decimals): {floor}")
    hb = ["match" if x["label"] == "yes" else "no" for x in rows]
    for t in (0.40, 0.45, 0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80):
        pred = ["match" if x["cos"] >= t else "no" for x in rows]
        print(f"  threshold {t:.2f}: binary kappa={kappa(pred, hb):.2f} acc={sum(p == h for p, h in zip(pred, hb)) / len(hb):.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
