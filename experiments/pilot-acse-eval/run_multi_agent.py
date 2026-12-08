#!/usr/bin/env python
"""Run the multi-agent threat modeler (condition 5, adaptive) or its non-adaptive ablation (condition 4) on the pilot.

    python experiments/pilot-acse-eval/run_multi_agent.py --provider mock-ma-oracle            # oracle: P=R=1 expected
    python experiments/pilot-acse-eval/run_multi_agent.py --provider mock-ma-gaps              # adaptive must recover gaps
    python experiments/pilot-acse-eval/run_multi_agent.py --no-adaptive --provider mock-ma-gaps
    python experiments/pilot-acse-eval/run_multi_agent.py --limit 1 --model gemini-3.5-flash-lite

Writes results/<date>_<experiment>-multi-agent-<adaptive|fixed>_<id>/{config.yaml, raw/<scenario>.json, metrics.json}.
raw/<scenario>.json holds the final threat model AND the complete blackboard (system model, every candidate with
provenance and verdict, every agent call with tokens), so TAR can be computed later without re-running.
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
from tmexp.agents.coordinator import Coordinator, MultiAgentConfig  # noqa: E402
from tmexp.agents.verification import DedupConfig  # noqa: E402
from tmexp.agents.mock import MockAgentProvider  # noqa: E402
from tmexp.llm import make_provider  # noqa: E402
from tmexp.runs import new_run, write_json  # noqa: E402
from tmexp.scoring import MatchConfig, authors_set_metrics, threat_level_metrics  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=HERE / "config.yaml", type=Path)
    ap.add_argument("--provider", default=None, help="gemini | anthropic | mock-ma-oracle | mock-ma-gaps")
    ap.add_argument("--model", default=None, help="override the model name")
    ap.add_argument("--no-adaptive", action="store_true", help="condition 4: same agents, refinement loop disabled")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--defence", type=lambda v: v.lower() in ("1", "true", "on", "yes"), default=None, help="override provenance_tags (on/off)")
    args = ap.parse_args()

    cfg = yaml.safe_load(args.config.read_text())
    base = cfg["conditions"]["single_prompt"]
    ma = cfg["conditions"]["multi_agent"]
    provider_name = args.provider or ma.get("provider") or base["provider"]
    model = args.model or ma.get("model") or base["model"]
    scenarios = cfg["dataset"]["scenarios"][: args.limit]
    ma_cfg = MultiAgentConfig(adaptive=not args.no_adaptive and ma.get("adaptive", True),
                              max_refinement_rounds=ma.get("max_refinement_rounds", 2),
                              max_gap_cells_per_round=ma.get("max_gap_cells_per_round", 8),
                              analyst_partition=ma.get("analyst_partition") or MultiAgentConfig().analyst_partition,
                              use_chain_analyst=ma.get("use_chain_analyst", True), use_critic=ma.get("use_critic", True),
                              use_mitigator=ma.get("use_mitigator", True), use_knowledge=ma.get("use_knowledge", True),
                              use_agentic_analyst=ma.get("use_agentic_analyst", True), use_risk_scorer=ma.get("use_risk_scorer", True),
                              adequacy_check=ma.get("adequacy_check", True), mitigation_retry=ma.get("mitigation_retry", True),
                              provenance_tags=args.defence if args.defence is not None else ma.get("provenance_tags", False), offtask_detector=ma.get("offtask_detector", True),
                              dedup=DedupConfig(**{k: v for k, v in (ma.get("dedup") or {}).items() if k in DedupConfig.__dataclass_fields__}))
    if provider_name.startswith("mock") and ma_cfg.dedup.method == "judge":
        ma_cfg.dedup.method = "lexical"          # mocks never call an API
    match_cfg = MatchConfig()
    variant = ("adaptive" if ma_cfg.adaptive else "fixed") + ("-defended" if ma_cfg.provenance_tags else "")
    run_cfg = {"experiment": f"{cfg['experiment']}-multi-agent-{variant}", "condition": "multi_agent_adaptive" if ma_cfg.adaptive else "multi_agent_fixed",
               "provider": provider_name, "model": model if not provider_name.startswith("mock") else provider_name,
               "sampling": {k: base.get(k) for k in ("temperature", "seed", "thinking_level", "max_tokens")},
               "multi_agent": ma_cfg.to_dict(), "input": base["input"], "dataset": cfg["dataset"], "scenarios": scenarios, "matcher": match_cfg.__dict__}
    run_dir = new_run(run_cfg["experiment"], run_cfg)
    print(f"run dir: {run_dir}")
    run_cfg_prompts = {k: Coordinator(ma_cfg, MockAgentProvider("mock-ma-oracle")).templates[k][1] for k in ma_cfg.prompts}
    (run_dir / "config.yaml").write_text(yaml.safe_dump(dict(yaml.safe_load((run_dir / "config.yaml").read_text()), prompt_sha256_12=run_cfg_prompts), sort_keys=False))

    per = {}
    for name in scenarios:
        sc = load_scenario(name)
        if provider_name.startswith("mock-ma"):
            provider = MockAgentProvider(provider_name, reference=sc.threats)
        else:
            provider = make_provider(provider_name, **{k: v for k, v in dict(base, model=model).items() if k in ("model", "effort", "max_tokens", "temperature", "seed", "thinking_level")})
        coord = Coordinator(ma_cfg, provider, with_diagram=base["input"] == "with_diagram", work_dir=run_dir / "analysis")
        bb = coord.run(sc)
        threats = bb.final_threats()
        full_text = "\n".join(c.completion.get("text") or "" for c in bb.calls)
        calls = bb.calls
        rec = {"scenario": name, "threats": threats, "blackboard": bb.to_dict(),
               "n_calls": len(calls), "errors": [c.completion["error"] for c in calls if c.completion.get("error")],
               "parse_errors": [f"{c.agent}: {c.parse_error}" for c in calls if c.parse_error],
               "completion": {"error": None, "input_tokens": sum(c.completion.get("input_tokens") or 0 for c in calls),
                              "output_tokens": sum(c.completion.get("output_tokens") or 0 for c in calls)},
               "n_generated": len(threats), "n_reference": len(sc.threats),
               "n_candidates": len(bb.candidates), "n_dropped": sum(c.status == "dropped" for c in bb.candidates),
               "n_merged": sum(c.status == "merged" for c in bb.candidates), "rounds_run": bb.rounds_run, "verification": bb.verification, "tar": bb.tar(),
               "authors_set_metrics": authors_set_metrics(json.dumps(threats), sc.threats),
               "threat_level": threat_level_metrics(threats, sc.threats, match_cfg)}
        rec["graph_summary"] = bb.graph.summary() if bb.graph else None
        write_json(run_dir / "raw" / f"{name}.json", rec)
        if bb.graph:
            write_json(run_dir / "raw" / f"{name}.graph.json", bb.graph.to_dict())
        per[name] = rec
        tl = rec["threat_level"]
        gs = rec["graph_summary"] or {}
        print(f"  {name:40s} graph={gs.get('nodes')}n/{gs.get('edges')}e/{gs.get('issues')}i calls={len(calls):2d} cand={rec['n_candidates']:2d} kept={len(threats):2d} drop={rec['n_dropped']} merge={rec['n_merged']} rounds={bb.rounds_run}"
              f" ref={len(sc.threats):2d} P={tl['precision']:.2f} R={tl['recall']:.2f} F1={tl['f1']:.2f} stride_frac={rec['authors_set_metrics']['stride_fraction_identified']:.2f}"
              f" tok_in={rec['completion']['input_tokens']} out={rec['completion']['output_tokens']}" + (f" ERRORS={len(rec['errors'])} PARSE={len(rec['parse_errors'])}" if rec["errors"] or rec["parse_errors"] else ""))
        for n in bb.notes:
            print(f"      note: {n}")

    def mean(f):
        v = [f(r) for r in per.values()]
        return {"mean": statistics.mean(v), "stdev": statistics.pstdev(v) if len(v) > 1 else 0.0}

    metrics = {"n_scenarios": len(per), "variant": variant,
               "errors": sum(1 for r in per.values() if r["errors"]),
               "threat_level": {k: mean(lambda r, k=k: r["threat_level"][k]) for k in ("precision", "recall", "f1", "redundancy")},
               "authors_set_metrics": {k: mean(lambda r, k=k: r["authors_set_metrics"][k]) for k in
                                       ("stride_fraction_identified", "stride_false_positive", "affected_components_recall", "cwe_recall", "mitre_recall", "owasp_recall")},
               "tokens": {"input": sum(r["completion"]["input_tokens"] for r in per.values()), "output": sum(r["completion"]["output_tokens"] for r in per.values())},
               "calls_total": sum(r["n_calls"] for r in per.values()),
               "per_scenario": {n: {"precision": r["threat_level"]["precision"], "recall": r["threat_level"]["recall"], "f1": r["threat_level"]["f1"],
                                    "n_generated": r["n_generated"], "n_reference": r["n_reference"], "n_candidates": r["n_candidates"],
                                    "rounds_run": r["rounds_run"], "n_calls": r["n_calls"]} for n, r in per.items()}}
    write_json(run_dir / "metrics.json", metrics)
    print(json.dumps({k: metrics[k] for k in ("n_scenarios", "errors", "threat_level", "tokens", "calls_total")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
