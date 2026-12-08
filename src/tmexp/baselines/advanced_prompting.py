"""Condition 3, "advanced prompting techniques" on a single model.

Three techniques, each a versioned prompt file plus a small amount of code:

- chain_of_thought : the authors' template wrapped in an explicit reasoning procedure (prompts/acse-eval/advanced/cot_v1.md)
- few_shot         : the authors' template preceded by exemplar threats from the reference model of a scenario that is
                     NOT evaluated (prompts/acse-eval/advanced/fewshot_v1.md). The exemplar scenario is chosen
                     deterministically from the non-evaluated scenarios, so there is no leakage of ground truth.
- self_consistency : N samples of the base prompt at temperature > 0, merged by majority vote over threat clusters.

STATUS: DRAFT. The self-consistency merge rule (how two sampled threats are deemed "the same") is a matching
decision of the same kind as the open matching rule in section 5; it is isolated here so it can be swapped.
"""
from __future__ import annotations

import difflib
import json
import random
from dataclasses import dataclass, asdict

from ..acse_eval import Scenario, list_scenarios, load_scenario
from ..schema import normalise_threat
from .single_prompt import build_prompt, load_prompt

TECHNIQUES = ("chain_of_thought", "few_shot", "self_consistency")

_EXEMPLAR_FIELDS = ("threatID", "threatName", "affectedComponents", "frameworks", "cwe", "vulnerabilityDetails",
                    "impact", "likelihood", "recommendations")


def choose_exemplar_scenario(evaluated: list[str], seed: int = 42) -> str:
    """Deterministic pick among scenarios that are NOT evaluated (no ground-truth leakage)."""
    pool = sorted(set(list_scenarios()) - set(evaluated))
    if not pool:
        raise ValueError("no non-evaluated scenario left to draw few-shot exemplars from")
    return random.Random(seed).choice(pool)


def exemplar_threats(scenario: Scenario, k: int) -> list[dict]:
    out = []
    for t in scenario.threats[:k]:
        e = {f: t[f] for f in _EXEMPLAR_FIELDS if f in t}
        if isinstance(e.get("recommendations"), list):
            e["recommendations"] = e["recommendations"][:1]      # keep the exemplar short
        out.append(e)
    return out


def build_cot_prompt(cot_template: str, base_template: str, scenario: Scenario, with_diagram: bool) -> str:
    base = build_prompt(base_template, scenario, with_diagram)
    return cot_template.replace("{base_prompt}", base)


def build_fewshot_prompt(fs_template: str, base_template: str, scenario: Scenario, with_diagram: bool,
                         exemplar: Scenario, k: int) -> str:
    if exemplar.name == scenario.name:
        raise ValueError("few-shot exemplar must come from a different scenario than the one evaluated")
    base = build_prompt(base_template, scenario, with_diagram)
    ex = json.dumps(exemplar_threats(exemplar, k), indent=1)
    return fs_template.replace("{examples}", ex).replace("{example_scenario}", exemplar.name).replace("{base_prompt}", base)


@dataclass
class SelfConsistencyConfig:
    """DRAFT merge rule for self-consistency. Recorded in the run config."""
    version: str = "sc-merge-v0-draft"
    n_samples: int = 3
    min_votes: int = 2                  # a threat is kept if at least this many samples contain it
    name_similarity: float = 0.60       # difflib ratio on lower-cased names ...
    text_similarity: float = 0.50       # ... or on normalised name+description
    require_stride_overlap: bool = True


def _same(a, b, cfg: SelfConsistencyConfig) -> bool:
    if cfg.require_stride_overlap and a.stride and b.stride and not set(a.stride) & set(b.stride):
        return False
    if difflib.SequenceMatcher(None, a.name.lower(), b.name.lower()).ratio() >= cfg.name_similarity:
        return True
    return difflib.SequenceMatcher(None, a.text, b.text).ratio() >= cfg.text_similarity


def merge_samples(samples: list[list[dict]], cfg: SelfConsistencyConfig) -> tuple[list[dict], dict]:
    """Cluster threats across samples (greedy, first member is the representative) and keep clusters supported by
    at least cfg.min_votes distinct samples. Returns (merged_threats, stats)."""
    clusters: list[dict] = []          # {"rep": Threat, "raw": dict, "votes": set[int], "members": int}
    for si, sample in enumerate(samples):
        for ti, raw in enumerate(sample):
            t = normalise_threat(raw, ti)
            for c in clusters:
                if _same(c["rep"], t, cfg):
                    c["votes"].add(si); c["members"] += 1
                    break
            else:
                clusters.append({"rep": t, "raw": raw, "votes": {si}, "members": 1})
    kept = [c for c in clusters if len(c["votes"]) >= cfg.min_votes]
    merged = []
    for i, c in enumerate(kept):
        raw = dict(c["raw"])
        raw["_self_consistency"] = {"votes": len(c["votes"]), "members": c["members"]}
        merged.append(raw)
    stats = {"merge": asdict(cfg), "n_samples": len(samples), "threats_per_sample": [len(s) for s in samples],
             "n_clusters": len(clusters), "n_kept": len(kept),
             "votes_histogram": {str(v): sum(1 for c in clusters if len(c["votes"]) == v) for v in range(1, len(samples) + 1)}}
    return merged, stats
