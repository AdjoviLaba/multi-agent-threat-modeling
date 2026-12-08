"""LLM-judge matcher: pairwise "is generated threat B the same threat as reference threat A?".

STATUS: DRAFT (judge-v1-draft). Its verdicts must be compared with reference labels on the adjudication
sheets before any metric based on it is reported.

Design choices that make it reproducible: versioned rubric prompt (prompts/matcher/judge_same_threat_v1.md),
temperature 0, fixed seed, verdicts cached on disk keyed by (model, prompt sha, pair texts) so re-scoring never
re-spends quota, and both threat texts passed as JSON so the judge sees exactly what the scorer sees.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, asdict
from pathlib import Path

from .baselines.single_prompt import load_prompt
from .llm import make_provider

VERDICTS = ("yes", "partial", "no")
_JUDGE_FIELDS = ("threatID", "threatName", "affectedComponents", "frameworks", "cwe", "vulnerabilityDetails",
                 "description", "Threat Type", "Scenario", "Potential Impact", "attackerPerspective")


@dataclass
class JudgeConfig:
    version: str = "judge-v1-draft"
    prompt_file: str = "prompts/matcher/judge_same_threat_v1.md"
    provider: str = "gemini"
    model: str = "gemini-3.5-flash-lite"
    temperature: float = 0.0
    seed: int = 42
    max_tokens: int = 400
    partial_counts_as_match: bool = False    # research decision: does "partial" count as a TP? default no


def judge_view(t: dict) -> dict:
    """The subset of a threat object shown to the judge (no recommendations, no ratings)."""
    v = {k: t[k] for k in _JUDGE_FIELDS if k in t and t[k] not in (None, "", [])}
    return v or t


def parse_verdict(text: str) -> tuple[str | None, str | None, str | None]:
    """Return (verdict, reason, error)."""
    s = text.strip()
    m = re.search(r"```(?:json)?\s*(.*?)```", s, re.S)
    cands = [m.group(1)] if m else []
    cands.append(s)
    i, j = s.find("{"), s.rfind("}")
    if i != -1 and j > i:
        cands.append(s[i:j + 1])
    for c in cands:
        try:
            d = json.loads(c)
        except json.JSONDecodeError:
            continue
        if isinstance(d, dict):
            v = str(d.get("verdict", "")).strip().lower()
            if v in VERDICTS:
                return v, str(d.get("reason", ""))[:500], None
    m = re.search(r"\b(yes|partial|no)\b", s.lower())      # last resort: bare word
    return (m.group(1), None, "verdict parsed from bare word") if m else (None, None, "no verdict found in judge output")


class LLMJudge:
    def __init__(self, cfg: JudgeConfig, cache_file: Path, provider=None):
        self.cfg = cfg
        self.template, self.prompt_sha = load_prompt(cfg.prompt_file)
        self.cache_file = cache_file
        self.cache: dict[str, dict] = json.loads(cache_file.read_text()) if cache_file.exists() else {}
        self.provider = provider or make_provider(cfg.provider, model=cfg.model, temperature=cfg.temperature,
                                                  seed=cfg.seed, max_tokens=cfg.max_tokens)
        self.requests = 0

    def _key(self, ref_json: str, gen_json: str) -> str:
        return hashlib.sha256(f"{self.cfg.model}|{self.prompt_sha}|{ref_json}|{gen_json}".encode()).hexdigest()

    def build_prompt(self, ref: dict, gen: dict) -> tuple[str, str, str]:
        rj = json.dumps(judge_view(ref), indent=1, ensure_ascii=False)
        gj = json.dumps(judge_view(gen), indent=1, ensure_ascii=False)
        return self.template.replace("{reference}", rj).replace("{generated}", gj), rj, gj

    def judge(self, ref: dict, gen: dict) -> dict:
        """Return {"verdict", "reason", "error", "cached", "completion"(when fresh)}."""
        prompt, rj, gj = self.build_prompt(ref, gen)
        k = self._key(rj, gj)
        if k in self.cache:
            return dict(self.cache[k], cached=True)
        comp = self.provider.complete(prompt)
        if comp.error:
            return {"verdict": None, "reason": None, "error": comp.error, "cached": False}
        v, reason, err = parse_verdict(comp.text)
        self.requests += 1
        retried = False
        if v is None:                         # thinking models occasionally exhaust the output cap before the JSON: one more try
            comp2 = self.provider.complete(prompt)
            self.requests += 1
            retried = True
            if not comp2.error:
                v, reason, err = parse_verdict(comp2.text)
                comp = comp2
        rec = {"verdict": v, "reason": reason, "error": err, "model": comp.model, "input_tokens": comp.input_tokens,
               "output_tokens": comp.output_tokens, "latency_s": comp.latency_s, "retried": retried}
        if v is not None:                     # never cache failures
            self.cache[k] = rec
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            self.cache_file.write_text(json.dumps(self.cache))
        return dict(rec, cached=False)

    def is_match(self, verdict: str | None) -> bool:
        return verdict == "yes" or (verdict == "partial" and self.cfg.partial_counts_as_match)

    def to_dict(self) -> dict:
        return dict(asdict(self.cfg), prompt_sha256_12=self.prompt_sha)
