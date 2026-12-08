"""Layer 5 helpers (architecture v1): adequacy checking of recommendations, in-pipeline (self-check, one retry of the
mitigation agent for threats judged inadequate or partial) and offline (TRA scoring of any run with a separate judge model).

TRA STATUS: DRAFT. `tra_summary` computes the share of threats whose recommendations are judged adequate; the paper's
definition (unit of counting, whether only matched threats count, who judges, human validation) is not fixed.
Nothing computed here is a reportable number until that definition is recorded.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, asdict
from pathlib import Path

from ..baselines.single_prompt import load_prompt
from ..llm import make_provider
from ..schema import normalise_threat

VERDICTS = ("adequate", "partial", "inadequate")
_THREAT_FIELDS = ("threatID", "threatName", "affectedComponents", "frameworks", "cwe", "vulnerabilityDetails", "description",
                  "Threat Type", "Scenario", "Potential Impact", "attackPath")


@dataclass
class AdequacyConfig:
    version: str = "adequacy-v1-draft"
    prompt_file: str = "prompts/agents/adequacy_v1.md"
    provider: str = "gemini"
    model: str = "gemini-3.5-flash-lite"
    temperature: float = 0.0
    seed: int = 42
    max_tokens: int = 400

    def to_dict(self) -> dict:
        return asdict(self)


def threat_view(t: dict) -> dict:
    return {k: t[k] for k in _THREAT_FIELDS if k in t and t[k] not in (None, "", [])}


def recommendations_of(t: dict) -> list:
    recs = t.get("recommendations") or t.get("mitigations") or []
    return recs if isinstance(recs, list) else [recs]


def parse_adequacy(text: str) -> tuple[str | None, dict, str | None]:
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
        if isinstance(d, dict) and str(d.get("verdict", "")).lower() in VERDICTS:
            return str(d["verdict"]).lower(), {"reason": str(d.get("reason", ""))[:400], "missing": d.get("missing"), "concrete": d.get("concrete")}, None
    m = re.search(r"\b(adequate|partial|inadequate)\b", s.lower())
    return (m.group(1), {}, "verdict parsed from bare word") if m else (None, {}, "no verdict found")


class AdequacyChecker:
    """Caches verdicts per (model, prompt hash, threat, recommendations); failed calls are never cached."""

    def __init__(self, cfg: AdequacyConfig, cache_file: Path | None, provider=None):
        self.cfg = cfg
        self.template, self.prompt_sha = load_prompt(cfg.prompt_file)
        self.cache_file = cache_file
        self.cache: dict[str, dict] = json.loads(cache_file.read_text()) if cache_file and cache_file.exists() else {}
        self.provider = provider or make_provider(cfg.provider, model=cfg.model, temperature=cfg.temperature, seed=cfg.seed, max_tokens=cfg.max_tokens)
        self.requests = 0

    def check(self, threat: dict) -> dict:
        tv = json.dumps(threat_view(threat), indent=1, ensure_ascii=False)
        rv = json.dumps(recommendations_of(threat), indent=1, ensure_ascii=False)
        key = hashlib.sha256(f"{self.cfg.model}|{self.prompt_sha}|{tv}|{rv}".encode()).hexdigest()
        if key in self.cache:
            return dict(self.cache[key], cached=True)
        if not recommendations_of(threat):
            return {"verdict": "inadequate", "reason": "no recommendations", "missing": "any mitigation", "concrete": False, "cached": False, "error": None}
        if hasattr(self.provider, "set_role"):
            self.provider.set_role("adequacy_checker", None)
        comp = self.provider.complete(self.template.replace("{threat}", tv).replace("{recommendations}", rv))
        if comp.error:
            return {"verdict": None, "reason": None, "error": comp.error, "cached": False}
        v, extra, err = parse_adequacy(comp.text)
        rec = {"verdict": v, **extra, "error": err, "model": comp.model, "input_tokens": comp.input_tokens, "output_tokens": comp.output_tokens}
        self.requests += 1
        if v is not None and self.cache_file is not None:
            self.cache[key] = rec
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            self.cache_file.write_text(json.dumps(self.cache))
        return dict(rec, cached=False)

    def to_dict(self) -> dict:
        return dict(self.cfg.to_dict(), prompt_sha256_12=self.prompt_sha)


def tra_summary(verdicts: list[dict]) -> dict:
    """DRAFT TRA: adequate / judged. Also reports the share counting partial as half, for the researcher's choice."""
    judged = [v for v in verdicts if v.get("verdict") in VERDICTS]
    c = Counter(v["verdict"] for v in judged)
    n = len(judged)
    return {"definition": "DRAFT: TRA = adequate / judged threats (partial counts 0); TRA_half counts partial as 0.5", "n_threats": len(verdicts), "n_judged": n,
            "counts": dict(c), "tra": (c["adequate"] / n) if n else None, "tra_half": ((c["adequate"] + 0.5 * c["partial"]) / n) if n else None,
            "errors": sum(1 for v in verdicts if v.get("verdict") not in VERDICTS)}
