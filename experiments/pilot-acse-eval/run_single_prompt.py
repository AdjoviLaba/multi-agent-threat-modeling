#!/usr/bin/env python
"""Run the single-prompt condition of the ACSE-Eval pilot and score it.

    python experiments/pilot-acse-eval/run_single_prompt.py --provider mock-oracle   # dry run, no API key
    python experiments/pilot-acse-eval/run_single_prompt.py                          # real run (ANTHROPIC_API_KEY)

Writes results/<date>_pilot-acse-eval-single-prompt_<id>/{config.yaml, raw/<scenario>.json, metrics.json}.
"""
from __future__ import annotations

import argparse
import json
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
from tmexp.baselines.single_prompt import build_prompt, load_prompt  # noqa: E402
from tmexp.llm import make_provider  # noqa: E402
from tmexp.runs import new_run, write_json  # noqa: E402
from tmexp.schema import parse_model_output  # noqa: E402
from tmexp.scoring import MatchConfig, authors_set_metrics, threat_level_metrics  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=HERE / "config.yaml", type=Path)
    ap.add_argument("--provider", default=None, help="override provider: anthropic | mock-oracle | mock-empty | mock-garbage")
    ap.add_argument("--limit", type=int, default=None, help="only the first N scenarios")
    args = ap.parse_args()

    cfg = yaml.safe_load(args.config.read_text())
    cond = cfg["conditions"]["single_prompt"]
    provider_name = args.provider or cond["provider"]
    scenarios = cfg["dataset"]["scenarios"][: args.limit]
    template, prompt_sha = load_prompt(cond["prompt"])
    with_diagram = cond["input"] == "with_diagram"
    match_cfg = MatchConfig()

    run_cfg = {"experiment": f"{cfg['experiment']}-single-prompt", "condition": "single_prompt", "provider": provider_name,
               "model": cond["model"] if not provider_name.startswith("mock") else provider_name,
               "sampling": {k: cond.get(k) for k in ("effort", "temperature", "seed", "thinking_level", "max_tokens")},
               "prompt_file": cond["prompt"], "prompt_sha256_12": prompt_sha,
               "input": cond["input"], "dataset": cfg["dataset"], "scenarios": scenarios, "matcher": match_cfg.__dict__}
    run_dir = new_run(run_cfg["experiment"], run_cfg)
    print(f"run dir: {run_dir}")

    provider = make_provider(provider_name, **{k: cond[k] for k in ("model", "effort", "max_tokens", "temperature", "seed", "thinking_level") if k in cond})

    per_scenario = {}
    for name in scenarios:
        sc = load_scenario(name)
        if hasattr(provider, "reference"):
            provider.reference = sc.threats
        prompt = build_prompt(template, sc, with_diagram)
        comp = provider.complete(prompt)
        threats, parse_err = parse_model_output(comp.text) if not comp.error else ([], comp.error)
        rec = {"scenario": name, "prompt_chars": len(prompt), "completion": comp.to_dict(), "parse_error": parse_err,
               "n_generated": len(threats), "n_reference": len(sc.threats),
               "authors_set_metrics": authors_set_metrics(comp.text, sc.threats),
               "threat_level": threat_level_metrics(threats, sc.threats, match_cfg)}
        write_json(run_dir / "raw" / f"{name}.json", rec)
        per_scenario[name] = rec
        tl = rec["threat_level"]
        print(f"  {name:40s} gen={len(threats):2d} ref={len(sc.threats):2d} P={tl['precision']:.2f} R={tl['recall']:.2f} F1={tl['f1']:.2f}"
              f"  stride_frac={rec['authors_set_metrics']['stride_fraction_identified']:.2f}"
              f"  tokens_in={comp.input_tokens} out={comp.output_tokens}" + (f"  ERROR={comp.error or parse_err}" if (comp.error or parse_err) else ""))

    def mean(key_fn):
        vals = [key_fn(r) for r in per_scenario.values()]
        return {"mean": statistics.mean(vals), "stdev": statistics.pstdev(vals) if len(vals) > 1 else 0.0}

    metrics = {
        "n_scenarios": len(per_scenario),
        "errors": sum(1 for r in per_scenario.values() if r["completion"]["error"] or r["parse_error"]),
        "threat_level": {k: mean(lambda r, k=k: r["threat_level"][k]) for k in ("precision", "recall", "f1", "redundancy")},
        "authors_set_metrics": {k: mean(lambda r, k=k: r["authors_set_metrics"][k]) for k in
                                ("stride_fraction_identified", "stride_false_positive", "affected_components_recall", "cwe_recall", "mitre_recall", "owasp_recall")},
        "tokens": {"input": sum(r["completion"]["input_tokens"] or 0 for r in per_scenario.values()),
                   "output": sum(r["completion"]["output_tokens"] or 0 for r in per_scenario.values())},
        "per_scenario": {n: {"precision": r["threat_level"]["precision"], "recall": r["threat_level"]["recall"], "f1": r["threat_level"]["f1"],
                             "n_generated": r["n_generated"], "n_reference": r["n_reference"]} for n, r in per_scenario.items()},
    }
    write_json(run_dir / "metrics.json", metrics)
    print(json.dumps({k: metrics[k] for k in ("n_scenarios", "errors", "threat_level", "tokens")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
