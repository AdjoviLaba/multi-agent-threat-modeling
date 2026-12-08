#!/usr/bin/env python
"""STRIDE-GPT `quick` condition of the ACSE-Eval pilot.

    python experiments/pilot-acse-eval/run_stride_gpt.py --dry-run     # writes the description files only, no LLM
    python experiments/pilot-acse-eval/run_stride_gpt.py               # real run (ANTHROPIC_API_KEY)
"""
from __future__ import annotations

import argparse
import statistics
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "src"))
from dotenv import load_dotenv  # noqa: E402
load_dotenv(ROOT / ".env")

from tmexp.acse_eval import load_scenario  # noqa: E402
from tmexp.baselines.stride_gpt_quick import extract_threats, run_quick, write_description  # noqa: E402
from tmexp.runs import new_run, write_json  # noqa: E402
from tmexp.scoring import MatchConfig, authors_set_metrics, threat_level_metrics  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=HERE / "config.yaml", type=Path)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    cfg = yaml.safe_load(args.config.read_text())
    cond = cfg["conditions"]["stride_gpt"]
    scenarios = cfg["dataset"]["scenarios"][: args.limit]
    match_cfg = MatchConfig()
    run_cfg = {"experiment": f"{cfg['experiment']}-stride-gpt", "condition": "stride_gpt", "tool": cond["tool"],
               "tool_version": cond["tool_version"], "model": cond["model"], "input": cond["input"], "dry_run": args.dry_run,
               "dataset": cfg["dataset"], "scenarios": scenarios, "matcher": match_cfg.__dict__}
    run_dir = new_run(run_cfg["experiment"], run_cfg)
    print(f"run dir: {run_dir}")
    per = {}
    for name in scenarios:
        sc = load_scenario(name)
        sdir = run_dir / "raw" / "stride-gpt" / name
        sdir.mkdir(parents=True, exist_ok=True)
        desc = write_description(sc, cond["input"] == "with_diagram", sdir / "description.md")
        if args.dry_run:
            print(f"  {name:40s} description written ({desc.stat().st_size} bytes)")
            continue
        rec = run_quick(desc, sdir, cond["model"], api_key_env=cond.get("api_key_env", "GOOGLE_API_KEY"))
        threats = extract_threats(rec.get("report") or {})
        rec.update({"scenario": name, "n_generated": len(threats), "n_reference": len(sc.threats),
                    "authors_set_metrics": authors_set_metrics(json_dumps(threats), sc.threats),
                    "threat_level": threat_level_metrics(threats, sc.threats, match_cfg)})
        write_json(run_dir / "raw" / f"{name}.json", rec)
        per[name] = rec
        tl = rec["threat_level"]
        print(f"  {name:40s} rc={rec['returncode']} gen={len(threats):2d} ref={len(sc.threats):2d} P={tl['precision']:.2f} R={tl['recall']:.2f} F1={tl['f1']:.2f}")
    if per:
        def mean(f):
            v = [f(r) for r in per.values()]
            return {"mean": statistics.mean(v), "stdev": statistics.pstdev(v) if len(v) > 1 else 0.0}
        metrics = {"n_scenarios": len(per), "errors": sum(1 for r in per.values() if r["returncode"] != 0),
                   "threat_level": {k: mean(lambda r, k=k: r["threat_level"][k]) for k in ("precision", "recall", "f1", "redundancy")},
                   "authors_set_metrics": {k: mean(lambda r, k=k: r["authors_set_metrics"][k]) for k in ("stride_fraction_identified", "mitre_recall")}}
        write_json(run_dir / "metrics.json", metrics)
        print(metrics["threat_level"])
    return 0


def json_dumps(x):
    import json
    return json.dumps(x)


if __name__ == "__main__":
    sys.exit(main())
