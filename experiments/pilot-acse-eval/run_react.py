#!/usr/bin/env python
"""Condition 3b: single-agent ReAct with tools and the layer-2 knowledge base, on the ACSE-Eval pilot.

    python experiments/pilot-acse-eval/run_react.py [--limit N] [--model gemini-3.5-flash-lite] [--provider mock-react]

Writes results/<date>_<experiment>-react_<id>/{config.yaml, raw/<scenario>.json (threats + every step), metrics.json}.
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
from tmexp.baselines.react_agent import ReActConfig, run_react  # noqa: E402
from tmexp.baselines.single_prompt import load_prompt  # noqa: E402
from tmexp.knowledge.catalog import Catalog  # noqa: E402
from tmexp.llm import Completion, make_provider  # noqa: E402
from tmexp.runs import new_run, write_json  # noqa: E402
from tmexp.scoring import MatchConfig, authors_set_metrics, threat_level_metrics  # noqa: E402


class MockReAct:
    """Scripted: lists files, reads one, looks up knowledge, then finishes with the reference threats (oracle)."""

    def __init__(self):
        self.reference, self.n = [], 0

    def complete(self, prompt, **_):
        self.n += 1
        scripts = ['Thought: inventory\nAction: list_files\nAction Input: {}', 'Thought: read\nAction: read_file\nAction Input: {"path": "cdk.ts", "start": 1, "end": 40}',
                   'Thought: knowledge\nAction: lookup_knowledge\nAction Input: {"query": "security group ingress 0.0.0.0/0"}']
        text = scripts[self.n - 1] if self.n <= len(scripts) else "Thought: done\nAction: finish\nAction Input: " + json.dumps({"threats": self.reference})
        return Completion(text=text, model="mock-react", stop_reason="end", stop_details=None, input_tokens=0, output_tokens=0, cache_read_input_tokens=None, latency_s=0.0, request_id=None)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=HERE / "config.yaml", type=Path)
    ap.add_argument("--provider", default=None); ap.add_argument("--model", default=None); ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--max-steps", type=int, default=None)
    a = ap.parse_args()
    cfg = yaml.safe_load(a.config.read_text())
    base, rc = cfg["conditions"]["single_prompt"], cfg["conditions"].get("single_agent_react", {})
    provider_name = a.provider or rc.get("provider") or base["provider"]
    model = a.model or rc.get("model") or base["model"]
    scenarios = cfg["dataset"]["scenarios"][: a.limit]
    react_cfg = ReActConfig(max_steps=a.max_steps or rc.get("max_steps", 20), knowledge_top_k=rc.get("knowledge_top_k", 8))
    _, prompt_sha = load_prompt(react_cfg.prompt_file)
    match_cfg = MatchConfig()
    run_cfg = {"experiment": f"{cfg['experiment']}-react", "condition": "single_agent_react", "provider": provider_name,
               "model": model if not provider_name.startswith("mock") else provider_name, "sampling": {k: base.get(k) for k in ("temperature", "seed", "thinking_level", "max_tokens")},
               "react": react_cfg.to_dict(), "prompt_sha256_12": prompt_sha, "knowledge": Catalog().versions(), "input": base["input"],
               "dataset": cfg["dataset"], "scenarios": scenarios, "matcher": match_cfg.__dict__}
    run_dir = new_run(run_cfg["experiment"], run_cfg)
    print(f"run dir: {run_dir}")
    catalog = Catalog()
    per = {}
    for name in scenarios:
        sc = load_scenario(name)
        if provider_name == "mock-react":
            provider = MockReAct(); provider.reference = sc.threats
        else:
            provider = make_provider(provider_name, **{k: v for k, v in dict(base, model=model).items() if k in ("model", "effort", "max_tokens", "temperature", "seed", "thinking_level")})
        res = run_react(sc, provider, react_cfg, catalog)
        rec = {"scenario": name, "threats": res.threats, "steps": res.steps, "finished": res.finished, "stop_reason": res.stop_reason,
               "n_steps": len(res.steps), "tool_calls": {t: sum(1 for s in res.steps if s.get("action") == t) for t in ("list_files", "read_file", "search_code", "lookup_knowledge")},
               "completion": {"error": "; ".join(res.errors) or None, "input_tokens": res.input_tokens, "output_tokens": res.output_tokens},
               "parse_error": None if res.threats else "no threats returned", "n_generated": len(res.threats), "n_reference": len(sc.threats),
               "authors_set_metrics": authors_set_metrics(json.dumps(res.threats), sc.threats), "threat_level": threat_level_metrics(res.threats, sc.threats, match_cfg)}
        write_json(run_dir / "raw" / f"{name}.json", rec); per[name] = rec
        tl = rec["threat_level"]
        print(f"  {name:40s} steps={len(res.steps):2d} tools={rec['tool_calls']} gen={len(res.threats):2d} ref={len(sc.threats):2d} P={tl['precision']:.2f} R={tl['recall']:.2f}"
              f" stride_frac={rec['authors_set_metrics']['stride_fraction_identified']:.2f} tok_in={res.input_tokens} out={res.output_tokens} [{res.stop_reason}]")

    def mean(f):
        v = [f(r) for r in per.values()]
        return {"mean": statistics.mean(v), "stdev": statistics.pstdev(v) if len(v) > 1 else 0.0}

    metrics = {"n_scenarios": len(per), "errors": sum(1 for r in per.values() if r["completion"]["error"] or r["parse_error"]),
               "finished": sum(1 for r in per.values() if r["finished"]), "steps": mean(lambda r: r["n_steps"]),
               "threat_level": {k: mean(lambda r, k=k: r["threat_level"][k]) for k in ("precision", "recall", "f1", "redundancy")},
               "authors_set_metrics": {k: mean(lambda r, k=k: r["authors_set_metrics"][k]) for k in ("stride_fraction_identified", "stride_false_positive", "affected_components_recall", "cwe_recall", "mitre_recall", "owasp_recall")},
               "tokens": {"input": sum(r["completion"]["input_tokens"] for r in per.values()), "output": sum(r["completion"]["output_tokens"] for r in per.values())},
               "calls_total": sum(r["n_steps"] for r in per.values()),
               "per_scenario": {n: {"n_generated": r["n_generated"], "n_reference": r["n_reference"], "n_steps": r["n_steps"], "finished": r["finished"]} for n, r in per.items()}}
    write_json(run_dir / "metrics.json", metrics)
    print(json.dumps({k: metrics[k] for k in ("n_scenarios", "errors", "finished", "tokens", "calls_total")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
