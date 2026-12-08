#!/usr/bin/env python
"""Adaptation trigger T2 experiment: base scenario, then a change variant, under the adaptive update and the fixed full re-run.

    python experiments/pilot-acse-eval/run_architecture_change.py --variant vdi-expose-rdp [--model gemini-3.5-flash-lite] [--provider mock-ma-oracle]
    python experiments/pilot-acse-eval/run_architecture_change.py --variant vdi-expose-rdp --base-run results/<multi-agent run>   # reuse an existing base run

Writes results/<date>_<experiment>-t2-<variant>_<id>/ with raw/base.json (unless reused), raw/adaptive-update.json,
raw/fixed-rerun.json, the graphs, and metrics.json comparing the two updates: counts (carried / stale / retired / new),
calls and tokens, and the overlap of threat names with the base model (lexical, until the matching rule is validated).
Scoring against the expert's expected additions/removals needs change.yaml's `expected` block to be filled.
"""
from __future__ import annotations

import argparse
import difflib
import json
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
from tmexp.agents.mock import MockAgentProvider  # noqa: E402
from tmexp.agents.verification import DedupConfig  # noqa: E402
from tmexp.llm import make_provider  # noqa: E402
from tmexp.runs import new_run, write_json  # noqa: E402

CHANGES = ROOT / "datasets" / "changes"


def _names(threats):
    return [str(t.get("threatName", "")) for t in threats]


def overlap(a: list[str], b: list[str], th: float = 0.75) -> int:
    """Threat names of a with a near-identical name in b (lexical stand-in for the matching rule)."""
    return sum(1 for x in a if any(difflib.SequenceMatcher(None, x.lower(), y.lower()).ratio() >= th for y in b))


def record(bb, sc, label):
    threats = bb.final_threats()
    calls = bb.calls
    return {"label": label, "scenario": sc.name, "threats": threats, "blackboard": bb.to_dict(), "n_calls": len(calls),
            "tokens": {"input": sum(c.completion.get("input_tokens") or 0 for c in calls), "output": sum(c.completion.get("output_tokens") or 0 for c in calls)},
            "errors": [c.completion.get("error") for c in calls if c.completion.get("error")], "graph_summary": bb.graph.summary() if bb.graph else None}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", required=True)
    ap.add_argument("--config", default=HERE / "config.yaml", type=Path)
    ap.add_argument("--provider", default=None)
    ap.add_argument("--model", default=None)
    ap.add_argument("--base-run", type=Path, default=None, help="reuse raw/<base>.json of an existing multi-agent run as the previous model")
    a = ap.parse_args()
    cfg = yaml.safe_load(a.config.read_text())
    base_cond, ma = cfg["conditions"]["single_prompt"], cfg["conditions"]["multi_agent"]
    provider_name = a.provider or ma.get("provider") or base_cond["provider"]
    model = a.model or ma.get("model") or base_cond["model"]
    change = yaml.safe_load((CHANGES / a.variant / "change.yaml").read_text())
    base_name = change["base"]

    def mk_cfg(adaptive: bool) -> MultiAgentConfig:
        return MultiAgentConfig(adaptive=adaptive, max_refinement_rounds=ma.get("max_refinement_rounds", 2), max_gap_cells_per_round=ma.get("max_gap_cells_per_round", 8),
                                analyst_partition=ma.get("analyst_partition") or MultiAgentConfig().analyst_partition,
                                use_knowledge=ma.get("use_knowledge", True), adequacy_check=ma.get("adequacy_check", True), mitigation_retry=ma.get("mitigation_retry", True),
                                dedup=DedupConfig(**{k: v for k, v in (ma.get("dedup") or {}).items() if k in DedupConfig.__dataclass_fields__}))

    def mk_provider(sc):
        if provider_name.startswith("mock-ma"):
            return MockAgentProvider(provider_name, reference=sc.threats)
        return make_provider(provider_name, **{k: v for k, v in dict(base_cond, model=model).items() if k in ("model", "effort", "max_tokens", "temperature", "seed", "thinking_level")})

    run_cfg = {"experiment": f"{cfg['experiment']}-t2-{a.variant}", "condition": "architecture_change", "variant": change, "provider": provider_name,
               "model": model if not provider_name.startswith("mock") else provider_name, "multi_agent": mk_cfg(True).to_dict(), "base_run": str(a.base_run) if a.base_run else None,
               "dataset": cfg["dataset"], "matcher": "lexical name overlap 0.75 (stand-in until the matching rule is validated)"}
    run_dir = new_run(run_cfg["experiment"], run_cfg)
    print(f"run dir: {run_dir}")
    work = run_dir / "analysis"

    base_sc = load_scenario(base_name)
    var_sc = load_scenario(a.variant, root=CHANGES)
    if a.base_run:
        prev = json.load(open(a.base_run / "raw" / f"{base_name}.json"))
        previous = {"threats": prev["threats"], "graph": prev["blackboard"]["graph"], "input_text": base_sc.input_text(False)}
        print(f"  base: reused {a.base_run.name} ({len(previous['threats'])} threats)")
    else:
        bb0 = Coordinator(mk_cfg(True), mk_provider(base_sc), work_dir=work).run(base_sc)
        base_rec = record(bb0, base_sc, "base"); write_json(run_dir / "raw" / "base.json", base_rec); write_json(run_dir / "raw" / "base.graph.json", bb0.graph.to_dict())
        previous = {"threats": base_rec["threats"], "graph": bb0.graph.to_dict(), "input_text": base_sc.input_text(False)}
        print(f"  base: {len(previous['threats'])} threats, {base_rec['n_calls']} calls")

    bb1 = Coordinator(mk_cfg(True), mk_provider(var_sc), work_dir=work).update(previous, var_sc)
    upd = record(bb1, var_sc, "adaptive-update"); upd["update"] = bb1.update
    write_json(run_dir / "raw" / "adaptive-update.json", upd); write_json(run_dir / "raw" / "adaptive-update.graph.json", bb1.graph.to_dict())
    print(f"  adaptive update: {len(upd['threats'])} threats, {upd['n_calls']} calls | " + ", ".join(f"{k}={v}" for k, v in (bb1.update.get("counts") or {}).items()))
    for n in bb1.notes:
        if n.startswith("T2"):
            print(f"      {n}")

    bb2 = Coordinator(mk_cfg(False), mk_provider(var_sc), work_dir=work).run(var_sc)
    fix = record(bb2, var_sc, "fixed-rerun")
    write_json(run_dir / "raw" / "fixed-rerun.json", fix); write_json(run_dir / "raw" / "fixed-rerun.graph.json", bb2.graph.to_dict())
    print(f"  fixed re-run: {len(fix['threats'])} threats, {fix['n_calls']} calls")

    base_names = _names(previous["threats"])
    metrics = {"variant": change["id"], "kind": change["kind"], "expected_filled": bool(change["expected"].get("added_threats") or change["expected"].get("removed_threats")),
               "base": {"n_threats": len(base_names)},
               "adaptive_update": {"n_threats": len(upd["threats"]), "calls": upd["n_calls"], "tokens": upd["tokens"], "counts": bb1.update.get("counts"),
                                   "stability_base_names_preserved": overlap(base_names, _names(upd["threats"])), "errors": len(upd["errors"])},
               "fixed_rerun": {"n_threats": len(fix["threats"]), "calls": fix["n_calls"], "tokens": fix["tokens"],
                               "stability_base_names_preserved": overlap(base_names, _names(fix["threats"])), "errors": len(fix["errors"])},
               "graph_diff": bb1.update["plan"]["diff"] if bb1.update else None}
    write_json(run_dir / "metrics.json", metrics)
    print(json.dumps({k: metrics[k] for k in ("adaptive_update", "fixed_rerun")}, indent=1)[:1500])
    return 0


if __name__ == "__main__":
    sys.exit(main())
