#!/usr/bin/env python
"""Adaptation trigger T3 experiment: apply a threat-landscape update to a previous model, adaptive update vs fixed full re-run.

    python experiments/pilot-acse-eval/run_landscape_change.py --update LU-2026-11-A --base-run results/<multi-agent run> [--scenario aws-vdi-architecture]
           [--model gemini-3.5-flash-lite] [--provider mock-ma-oracle]

The fixed variant re-runs the whole pipeline with the new entries added to its knowledge (what a non-adaptive system would
do at its next scheduled run). Writes results/<date>_<experiment>-t3-<update>_<id>/raw/{adaptive-update,fixed-rerun}.json and metrics.json.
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
from tmexp.knowledge.catalog import entries_from_update, load_landscape_update  # noqa: E402
from tmexp.knowledge.retriever import Retriever, RetrieverConfig  # noqa: E402
from tmexp.llm import make_provider  # noqa: E402
from tmexp.runs import new_run, write_json  # noqa: E402


def _names(ts):
    return [str(t.get("threatName", "")) for t in ts]


def overlap(a, b, th=0.75):
    return sum(1 for x in a if any(difflib.SequenceMatcher(None, x.lower(), y.lower()).ratio() >= th for y in b))


def record(bb, label):
    calls = bb.calls
    return {"label": label, "threats": bb.final_threats(), "blackboard": bb.to_dict(), "n_calls": len(calls),
            "tokens": {"input": sum(c.completion.get("input_tokens") or 0 for c in calls), "output": sum(c.completion.get("output_tokens") or 0 for c in calls)},
            "errors": [c.completion.get("error") for c in calls if c.completion.get("error")]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--update", required=True); ap.add_argument("--base-run", type=Path, required=True); ap.add_argument("--scenario", default=None)
    ap.add_argument("--config", default=HERE / "config.yaml", type=Path); ap.add_argument("--provider", default=None); ap.add_argument("--model", default=None)
    a = ap.parse_args()
    cfg = yaml.safe_load(a.config.read_text()); base_cond, ma = cfg["conditions"]["single_prompt"], cfg["conditions"]["multi_agent"]
    provider_name = a.provider or ma.get("provider") or base_cond["provider"]; model = a.model or ma.get("model") or base_cond["model"]
    update = load_landscape_update(a.update)
    raws = sorted(p for p in (a.base_run / "raw").glob("*.json") if not p.name.endswith(".graph.json"))
    prev_file = next((p for p in raws if a.scenario is None or p.stem == a.scenario), None)
    if prev_file is None:
        raise SystemExit("no base scenario found in the base run")
    prev = json.load(open(prev_file)); name = prev["scenario"]
    sc = load_scenario(name)
    previous = {"threats": prev["threats"], "graph": prev["blackboard"]["graph"]}

    def mk_cfg(adaptive):
        return MultiAgentConfig(adaptive=adaptive, max_refinement_rounds=ma.get("max_refinement_rounds", 2), max_gap_cells_per_round=ma.get("max_gap_cells_per_round", 8),
                                analyst_partition=ma.get("analyst_partition") or MultiAgentConfig().analyst_partition, use_knowledge=True,
                                adequacy_check=False, mitigation_retry=False,
                                dedup=DedupConfig(**{k: v for k, v in (ma.get("dedup") or {}).items() if k in DedupConfig.__dataclass_fields__}))

    def mk_provider():
        return MockAgentProvider(provider_name, reference=sc.threats) if provider_name.startswith("mock-ma") else \
            make_provider(provider_name, **{k: v for k, v in dict(base_cond, model=model).items() if k in ("model", "effort", "max_tokens", "temperature", "seed", "thinking_level")})

    run_cfg = {"experiment": f"{cfg['experiment']}-t3-{a.update}", "condition": "landscape_change", "update": update, "scenario": name, "base_run": a.base_run.name,
               "provider": provider_name, "model": model if not provider_name.startswith("mock") else provider_name, "multi_agent": mk_cfg(True).to_dict(),
               "matcher": "lexical name overlap 0.75 (stand-in until the matching rule is validated)"}
    run_dir = new_run(run_cfg["experiment"], run_cfg); print(f"run dir: {run_dir}"); work = run_dir / "analysis"
    print(f"  base: {a.base_run.name} / {name} ({len(previous['threats'])} threats)")

    bb1 = Coordinator(mk_cfg(True), mk_provider(), work_dir=work).update_knowledge(previous, sc, update)
    upd = record(bb1, "adaptive-update"); upd["update"] = bb1.update; write_json(run_dir / "raw" / "adaptive-update.json", upd)
    print(f"  adaptive update: {len(upd['threats'])} threats, {upd['n_calls']} calls | " + ", ".join(f"{k}={v}" for k, v in bb1.update["counts"].items()))
    for n in bb1.notes:
        if n.startswith("T3"):
            print(f"      {n}")

    coord = Coordinator(mk_cfg(False), mk_provider(), work_dir=work)
    coord.retriever = Retriever(cfg=RetrieverConfig(), extra_entries=entries_from_update(update))
    bb2 = coord.run(sc)
    fix = record(bb2, "fixed-rerun"); write_json(run_dir / "raw" / "fixed-rerun.json", fix)
    print(f"  fixed re-run: {len(fix['threats'])} threats, {fix['n_calls']} calls")

    base_names = _names(previous["threats"])
    new_ids = {e.id for e in entries_from_update(update)}
    def cites_new(ts):
        return sum(1 for t in ts if set(t.get("knowledgeRefs") or []) & new_ids)
    metrics = {"update": update["id"], "scenario": name, "base": {"n_threats": len(base_names)},
               "adaptive_update": {"n_threats": len(upd["threats"]), "calls": upd["n_calls"], "tokens": upd["tokens"], "counts": bb1.update["counts"],
                                   "affected_nodes": bb1.update["affected_nodes"], "threats_citing_new_entries": cites_new(upd["threats"]),
                                   "stability_base_names_preserved": overlap(base_names, _names(upd["threats"])), "errors": len(upd["errors"])},
               "fixed_rerun": {"n_threats": len(fix["threats"]), "calls": fix["n_calls"], "tokens": fix["tokens"], "threats_citing_new_entries": cites_new(fix["threats"]),
                               "stability_base_names_preserved": overlap(base_names, _names(fix["threats"])), "errors": len(fix["errors"])}}
    write_json(run_dir / "metrics.json", metrics)
    print(json.dumps({k: {kk: vv for kk, vv in metrics[k].items() if kk != "tokens"} for k in ("adaptive_update", "fixed_rerun")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
