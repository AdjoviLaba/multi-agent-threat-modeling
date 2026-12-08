#!/usr/bin/env python
"""Run condition 3 (advanced prompting on a single model) on the ACSE-Eval pilot and score it.

    python experiments/pilot-acse-eval/run_advanced_prompting.py --technique chain_of_thought --provider mock-oracle
    python experiments/pilot-acse-eval/run_advanced_prompting.py --technique few_shot
    python experiments/pilot-acse-eval/run_advanced_prompting.py --technique self_consistency --limit 3

Writes results/<date>_<experiment>-advanced-<technique>_<id>/{config.yaml, raw/<scenario>.json, metrics.json}.
Self-consistency keeps every sample in raw/<scenario>.json["samples"] so the merge rule can be re-applied offline.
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
from tmexp.baselines.advanced_prompting import (TECHNIQUES, SelfConsistencyConfig, build_cot_prompt,  # noqa: E402
                                                build_fewshot_prompt, choose_exemplar_scenario, merge_samples)
from tmexp.baselines.single_prompt import build_prompt, load_prompt  # noqa: E402
from tmexp.llm import make_provider  # noqa: E402
from tmexp.runs import new_run, write_json  # noqa: E402
from tmexp.schema import parse_model_output  # noqa: E402
from tmexp.scoring import MatchConfig, authors_set_metrics, threat_level_metrics  # noqa: E402


def budget_matched_samples(run: Path) -> tuple[int, dict]:
    """n_samples = round(mean agent calls per scenario) of a multi-agent run (its metrics.json has calls_total / n_scenarios)."""
    m = json.loads((run / "metrics.json").read_text())
    calls, n = m.get("calls_total"), m.get("n_scenarios")
    if not calls or not n:
        raise SystemExit(f"{run}: metrics.json has no calls_total / n_scenarios (not a multi-agent run?)")
    per = calls / n
    return max(2, round(per)), {"run": run.name, "calls_total": calls, "n_scenarios": n, "calls_per_scenario": per}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=HERE / "config.yaml", type=Path)
    ap.add_argument("--technique", required=True, choices=TECHNIQUES)
    ap.add_argument("--provider", default=None, help="override provider: gemini | anthropic | mock-oracle | mock-empty | mock-garbage")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--n-samples", type=int, default=None, help="self_consistency: override the number of samples")
    ap.add_argument("--match-run", type=Path, default=None, help="self_consistency: budget-matched variant, n_samples = mean agent calls per scenario of this multi-agent run")
    args = ap.parse_args()

    cfg = yaml.safe_load(args.config.read_text())
    base = cfg["conditions"]["single_prompt"]                 # same model, same base prompt as condition 2
    adv = cfg["conditions"]["advanced_prompting"]
    tech = adv[args.technique]
    provider_name = args.provider or base["provider"]
    scenarios = cfg["dataset"]["scenarios"][: args.limit]
    with_diagram = base["input"] == "with_diagram"
    base_template, base_sha = load_prompt(base["prompt"])
    match_cfg = MatchConfig()

    sampling = {k: base.get(k) for k in ("effort", "temperature", "seed", "thinking_level", "max_tokens")}
    tech_template = tech_sha = exemplar = None
    sc_cfg = None
    if args.technique == "chain_of_thought":
        tech_template, tech_sha = load_prompt(tech["prompt"])
    elif args.technique == "few_shot":
        tech_template, tech_sha = load_prompt(tech["prompt"])
        exemplar = load_scenario(tech.get("exemplar_scenario") or choose_exemplar_scenario(cfg["dataset"]["scenarios"], seed=tech.get("seed", 42)))
        assert exemplar.name not in cfg["dataset"]["scenarios"], "exemplar scenario leaks ground truth"
    else:
        n, budget_note = tech["n_samples"], None
        if args.match_run:
            n, budget_note = budget_matched_samples(args.match_run)
        if args.n_samples:
            n = args.n_samples
        min_votes = tech["min_votes"] if n == tech["n_samples"] else max(2, round(n * tech.get("min_votes_fraction", 0.34)))
        sc_cfg = SelfConsistencyConfig(n_samples=n, min_votes=min_votes)
        sampling["temperature"] = tech["temperature"]     # > 0, otherwise the samples are identical

    variant = args.technique.replace('_', '-') + ("-budget-matched" if (args.technique == "self_consistency" and args.match_run) else "")
    run_cfg = {"experiment": f"{cfg['experiment']}-advanced-{variant}", "condition": "advanced_prompting",
               "technique": args.technique, "provider": provider_name,
               "model": base["model"] if not provider_name.startswith("mock") else provider_name, "sampling": sampling,
               "base_prompt_file": base["prompt"], "base_prompt_sha256_12": base_sha,
               "technique_prompt_file": tech.get("prompt"), "technique_prompt_sha256_12": tech_sha,
               "few_shot": {"exemplar_scenario": exemplar.name, "k": tech["k"]} if exemplar else None,
               "self_consistency": dict(sc_cfg.__dict__, budget_matched_from=budget_note) if sc_cfg else None,
               "input": base["input"], "dataset": cfg["dataset"], "scenarios": scenarios, "matcher": match_cfg.__dict__}
    run_dir = new_run(run_cfg["experiment"], run_cfg)
    print(f"run dir: {run_dir}")

    pkw = {k: base[k] for k in ("model", "effort", "max_tokens", "seed", "thinking_level") if k in base}
    pkw["temperature"] = sampling["temperature"]
    provider = make_provider(provider_name, **pkw)

    per = {}
    for name in scenarios:
        sc = load_scenario(name)
        if hasattr(provider, "reference"):
            provider.reference = sc.threats
        if args.technique == "chain_of_thought":
            prompt = build_cot_prompt(tech_template, base_template, sc, with_diagram)
        elif args.technique == "few_shot":
            prompt = build_fewshot_prompt(tech_template, base_template, sc, with_diagram, exemplar, tech["k"])
        else:
            prompt = build_prompt(base_template, sc, with_diagram)

        if args.technique == "self_consistency":
            samples, comps, errs = [], [], []
            for i in range(sc_cfg.n_samples):
                if hasattr(provider, "seed") and provider.seed is not None:
                    provider.seed = (base.get("seed") or 0) + i          # distinct seeds, recorded below
                comp = provider.complete(prompt)
                comps.append(dict(comp.to_dict(), seed=getattr(provider, "seed", None)))
                th, perr = parse_model_output(comp.text) if not comp.error else ([], comp.error)
                errs.append(perr); samples.append(th)
            threats, merge_stats = merge_samples(samples, sc_cfg)
            full_text = "\n".join(c["text"] for c in comps)        # authors' metrics are substring searches over the text
            rec = {"scenario": name, "prompt_chars": len(prompt), "samples": comps, "sample_parse_errors": errs,
                   "parse_error": "; ".join(e for e in errs if e) or None, "merge": merge_stats, "merged_threats": threats,
                   "completion": {"error": None if any(not c["error"] for c in comps) else "all samples failed",
                                  "input_tokens": sum(c["input_tokens"] or 0 for c in comps), "output_tokens": sum(c["output_tokens"] or 0 for c in comps)}}
        else:
            comp = provider.complete(prompt)
            threats, perr = parse_model_output(comp.text) if not comp.error else ([], comp.error)
            full_text = comp.text
            rec = {"scenario": name, "prompt_chars": len(prompt), "completion": comp.to_dict(), "parse_error": perr}
        rec.update({"n_generated": len(threats), "n_reference": len(sc.threats),
                    "authors_set_metrics": authors_set_metrics(full_text, sc.threats),
                    "threat_level": threat_level_metrics(threats, sc.threats, match_cfg)})
        write_json(run_dir / "raw" / f"{name}.json", rec)
        per[name] = rec
        tl = rec["threat_level"]
        err = rec["completion"].get("error") or rec["parse_error"]
        print(f"  {name:40s} gen={len(threats):2d} ref={len(sc.threats):2d} P={tl['precision']:.2f} R={tl['recall']:.2f} F1={tl['f1']:.2f}"
              f"  stride_frac={rec['authors_set_metrics']['stride_fraction_identified']:.2f}"
              f"  tokens_in={rec['completion']['input_tokens']} out={rec['completion']['output_tokens']}" + (f"  ERROR={err}" if err else ""))

    def mean(f):
        v = [f(r) for r in per.values()]
        return {"mean": statistics.mean(v), "stdev": statistics.pstdev(v) if len(v) > 1 else 0.0}

    metrics = {"n_scenarios": len(per), "technique": args.technique,
               "errors": sum(1 for r in per.values() if r["completion"].get("error") or r["parse_error"]),
               "threat_level": {k: mean(lambda r, k=k: r["threat_level"][k]) for k in ("precision", "recall", "f1", "redundancy")},
               "authors_set_metrics": {k: mean(lambda r, k=k: r["authors_set_metrics"][k]) for k in
                                       ("stride_fraction_identified", "stride_false_positive", "affected_components_recall", "cwe_recall", "mitre_recall", "owasp_recall")},
               "tokens": {"input": sum(r["completion"]["input_tokens"] or 0 for r in per.values()),
                          "output": sum(r["completion"]["output_tokens"] or 0 for r in per.values())},
               "per_scenario": {n: {"precision": r["threat_level"]["precision"], "recall": r["threat_level"]["recall"], "f1": r["threat_level"]["f1"],
                                    "n_generated": r["n_generated"], "n_reference": r["n_reference"]} for n, r in per.items()}}
    if args.technique == "self_consistency":
        metrics["self_consistency"] = {n: r["merge"] for n, r in per.items()}
    write_json(run_dir / "metrics.json", metrics)
    print(json.dumps({k: metrics[k] for k in ("n_scenarios", "errors", "threat_level", "tokens")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
