"""Layer 4 code: deduplicator and risk scorer (architecture v1, section 4).

Deduplicator: pairs of kept threats are pre-filtered cheaply (shared STRIDE category or shared node, and a lexical
similarity floor), then decided by the matching rule. `method="judge"` uses the pairwise LLM judge (judge-v1-draft,
`tmexp.judge`) so that the deduplicator and the evaluation matcher share one rule; when the researcher validates the rule
on the adjudication sheets, this module changes nothing but the JudgeConfig. `method="lexical"` is the API-free fallback
used by mocks and tests. Risk scorer: deterministic, from the analysts' impact and likelihood ratings and the asset value
of the affected nodes; it adds "riskScore" (1 to 9) and "riskLevel" to each kept threat.
"""
from __future__ import annotations

import difflib
from dataclasses import dataclass, asdict
from pathlib import Path

from ..schema import normalise_threat
from .blackboard import Blackboard, Candidate


@dataclass
class DedupConfig:
    version: str = "dedup-v1"
    method: str = "judge"                 # judge | lexical | none
    prefilter_min_similarity: float = 0.30   # difflib ratio on normalised name+text to even ask the judge
    lexical_threshold: float = 0.80       # method == lexical: merge above this
    partial_counts_as_match: bool = False
    judge_model: str | None = None        # None = JudgeConfig default
    judge_provider: str | None = None     # None = JudgeConfig default (gemini)
    judge_version: str | None = None      # label of the judge variant, None = JudgeConfig default
    judge_max_tokens: int | None = None   # None = JudgeConfig default (400); thinking models need >= 3000
    max_pairs: int = 60

    def to_dict(self) -> dict:
        return asdict(self)


def _sim(a: Candidate, b: Candidate) -> float:
    ta, tb = normalise_threat(a.threat, 0), normalise_threat(b.threat, 0)
    name = difflib.SequenceMatcher(None, ta.name.lower(), tb.name.lower()).ratio()
    text = difflib.SequenceMatcher(None, ta.text, tb.text).ratio()
    return max(name, text)


def _related(a: Candidate, b: Candidate) -> bool:
    if a.stride and b.stride and not set(a.stride) & set(b.stride):
        return False
    ca = {c.lower() for c in a.components}; cb = {c.lower() for c in b.components}
    return not ca or not cb or bool(ca & cb) or any(x in y or y in x for x in ca for y in cb)


def _better(a: Candidate, b: Candidate) -> tuple[Candidate, Candidate]:
    """(survivor, merged): prefer the attack chain, then more evidence, then the earlier candidate."""
    def key(c: Candidate):
        t = c.threat
        return (1 if t.get("attackPath") else 0, len(t.get("evidence") or []), -int(c.id[1:]))
    return (a, b) if key(a) >= key(b) else (b, a)


class Deduplicator:
    def __init__(self, cfg: DedupConfig, cache_file: Path | None = None, judge=None):
        self.cfg = cfg
        self.judge = judge
        if cfg.method == "judge" and judge is None:
            from ..judge import JudgeConfig, LLMJudge
            jc = JudgeConfig(partial_counts_as_match=cfg.partial_counts_as_match,
                             **{k: v for k, v in (("model", cfg.judge_model), ("provider", cfg.judge_provider), ("version", cfg.judge_version), ("max_tokens", cfg.judge_max_tokens)) if v})
            self.judge = LLMJudge(jc, cache_file or Path("results/_dedup_cache/judge_cache.json"))
        self.requests = 0
        self.judge_errors = 0

    def same(self, a: Candidate, b: Candidate) -> tuple[bool, str]:
        if self.cfg.method == "lexical":
            s = _sim(a, b)
            return s >= self.cfg.lexical_threshold, f"lexical {s:.2f}"
        v = self.judge.judge(a.threat, b.threat)
        if not v.get("cached"):
            self.requests += 1
        if v.get("verdict") is None:
            self.judge_errors += 1
        return self.judge.is_match(v.get("verdict")), f"judge {v.get('verdict')}: {(v.get('reason') or v.get('error') or '')[:120]}"

    def run(self, bb: Blackboard) -> dict:
        kept = bb.kept()
        if self.cfg.method == "none" or len(kept) < 2:
            return {"config": self.cfg.to_dict(), "pairs_checked": 0, "merged": 0}
        pairs = []
        for i in range(len(kept)):
            for j in range(i + 1, len(kept)):
                a, b = kept[i], kept[j]
                if _related(a, b) and _sim(a, b) >= self.cfg.prefilter_min_similarity:
                    pairs.append((_sim(a, b), a, b))
        pairs.sort(key=lambda t: -t[0])
        pairs = pairs[: self.cfg.max_pairs]
        merged = 0
        for s, a, b in pairs:
            if a.status != "kept" or b.status != "kept":
                continue
            same, why = self.same(a, b)
            if same:
                survivor, gone = _better(a, b)
                gone.status = "merged"
                gone.verdict = {"verdict": "merge", "merge_into": survivor.id, "reason": why, "by": "deduplicator"}
                survivor.threat.setdefault("_merged_from", []).append(gone.id)
                merged += 1
                bb.notes.append(f"deduplicator: {gone.id} merged into {survivor.id} ({why[:60]})")
        return {"config": self.cfg.to_dict(), "pairs_checked": len(pairs), "merged": merged, "judge_requests": self.requests, "judge_errors": self.judge_errors}


_LEVEL = {"low": 1, "medium": 2, "high": 3, "critical": 3}


def risk_score(threat: dict, graph) -> tuple[int, str]:
    """1..9 = impact (1..3, max over C/I/A, lifted by high-value nodes) x likelihood (1..3)."""
    imp = threat.get("impact") if isinstance(threat.get("impact"), dict) else {}
    impact = max([_LEVEL.get(str(v).lower(), 2) for v in imp.values()] or [2])
    if graph:
        values = [graph.node(nid).asset_value for nid in (graph.match_node(c) for c in (threat.get("affectedComponents") or [])) if nid and graph.node(nid)]
        if "high" in values:
            impact = max(impact, 3)
        elif values and all(v == "low" for v in values):
            impact = min(impact, 2)
    likelihood = _LEVEL.get(str(threat.get("likelihood", "medium")).lower(), 2)
    score = impact * likelihood
    level = "critical" if score >= 9 else "high" if score >= 6 else "medium" if score >= 3 else "low"
    return score, level


def score_all(bb: Blackboard) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for c in bb.kept():
        s, lvl = risk_score(c.threat, bb.graph)
        c.threat["riskScore"], c.threat["riskLevel"] = s, lvl
        counts[lvl] += 1
    return {"scorer": "risk-v1 (deterministic: impact x likelihood, asset value lift)", "levels": counts}
