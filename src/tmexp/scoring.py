"""Scoring of a generated threat model against an ACSE-Eval reference.

Two layers:

1. `authors_set_metrics` reproduces the set-level metrics of ACSE-Eval/acse-eval-experiments
   scorer.py without inspect_ai (STRIDE categories, affected components, CWE / OWASP / ATT&CK IDs).
   They operate on the raw model output string exactly like the original (substring search), so
   numbers are comparable with the paper. ROUGE-L and sentence-embedding similarity are not ported.

2. `threat_level_metrics` is OUR matcher. STATUS: DRAFT v0, not validated against human labels.
   It pairs generated and reference threats one-to-one
   and derives precision / recall / F1, per-STRIDE completeness, false positives and redundancy.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, asdict
from itertools import combinations

from .schema import STRIDE, Threat, normalise_threat, norm_component

# --------------------------------------------------------------------------------------
# 1. Port of the authors' set-level metrics
# --------------------------------------------------------------------------------------

def _ref_sets(ref: list[dict]) -> dict[str, set[str]]:
    ts = [normalise_threat(t, i) for i, t in enumerate(ref)]
    raw_components = {c.strip() for t in ref for c in (t.get("affectedComponents") or []) if isinstance(c, str) and c.strip()}
    return {
        "stride": {s for t in ts for s in t.stride},
        "components_raw": raw_components,       # the original scorer searches the raw strings
        "cwe": {c for t in ts for c in t.cwe},
        "owasp": {o for t in ts for o in t.owasp},
        "mitre": {m for t in ts for m in t.mitre},
    }


def authors_set_metrics(model_output: str, ref: list[dict]) -> dict:
    r = _ref_sets(ref)
    low = model_output.lower()
    out: dict = {}
    # STRIDE: fraction of reference categories appearing as substrings of the (lower-cased) output
    out["stride_fraction_identified"] = (sum(1 for s in r["stride"] if s in low) / len(r["stride"])) if r["stride"] else 1.0
    found_stride = {s for s in STRIDE if s in low}
    out["stride_false_positive"] = len(found_stride - r["stride"]) / len(STRIDE)
    # components: raw substring search, as in the original
    comps = r["components_raw"]
    out["affected_components_recall"] = (sum(1 for c in comps if c in model_output) / len(comps)) if comps else 1.0
    # IDs
    cwes = {f"CWE-{m}" for m in re.findall(r"cwe[-\s]?(\d+)", low)}
    mitres = set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", model_output))
    owasps = {f"A{int(m):02d}" for m in re.findall(r"\bA(\d{1,2}):?(?:20\d{2})?\b", model_output)}
    out["cwe_recall"] = (len(cwes & r["cwe"]) / len(r["cwe"])) if r["cwe"] else 1.0
    out["mitre_recall"] = (len(mitres & r["mitre"]) / len(r["mitre"])) if r["mitre"] else 1.0
    out["owasp_recall"] = (len(owasps & r["owasp"]) / len(r["owasp"])) if r["owasp"] else 1.0
    return out


# --------------------------------------------------------------------------------------
# 2. DRAFT threat-level matcher (v0)
# --------------------------------------------------------------------------------------

@dataclass
class MatchConfig:
    """DRAFT v0 thresholds. Recorded in every run's config.yaml."""
    version: str = "match-v0-draft"
    require_stride_overlap: bool = True     # at least one STRIDE category in common
    min_component_jaccard: float = 0.0      # 0 => any shared component token suffices
    min_text_similarity: float = 0.35       # difflib ratio on normalised name+description
    min_total_score: float = 0.45           # weighted score threshold for accepting a pair
    w_text: float = 0.5
    w_component: float = 0.3
    w_stride: float = 0.2
    redundancy_similarity: float = 0.80     # generated pairs above this are near-duplicates


def _tokens(s: str) -> set[str]:
    return {w for w in s.split() if len(w) > 2}


def _component_overlap(a: list[str], b: list[str]) -> float:
    """Jaccard over component word tokens (so 'lambda function' matches 'lambda')."""
    ta = set().union(*[_tokens(norm_component(c)) for c in a]) if a else set()
    tb = set().union(*[_tokens(norm_component(c)) for c in b]) if b else set()
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def _text_sim(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a, b).ratio()


def pair_score(g: Threat, r: Threat, cfg: MatchConfig) -> float:
    stride_ok = bool(set(g.stride) & set(r.stride))
    if cfg.require_stride_overlap and g.stride and r.stride and not stride_ok:
        return 0.0
    comp = _component_overlap(g.components, r.components)
    if comp < cfg.min_component_jaccard:
        return 0.0
    txt = _text_sim(g.text, r.text)
    if txt < cfg.min_text_similarity:
        # allow a rescue if the names are near-identical
        if _text_sim(g.name.lower(), r.name.lower()) < 0.8:
            return 0.0
    return cfg.w_text * txt + cfg.w_component * comp + cfg.w_stride * (1.0 if stride_ok else 0.0)


def threat_level_metrics(generated: list[dict], ref: list[dict], cfg: MatchConfig | None = None) -> dict:
    cfg = cfg or MatchConfig()
    G = [normalise_threat(t, i) for i, t in enumerate(generated)]
    R = [normalise_threat(t, i) for i, t in enumerate(ref)]
    # greedy one-to-one assignment by descending pair score
    scores = sorted(((pair_score(g, r, cfg), gi, ri) for gi, g in enumerate(G) for ri, r in enumerate(R)), reverse=True)
    used_g, used_r, pairs = set(), set(), []
    for s, gi, ri in scores:
        if s < cfg.min_total_score:
            break
        if gi in used_g or ri in used_r:
            continue
        used_g.add(gi); used_r.add(ri); pairs.append({"generated": G[gi].id, "reference": R[ri].id, "score": round(s, 3)})
    tp = len(pairs); fp = len(G) - tp; fn = len(R) - tp
    precision = tp / len(G) if G else 0.0
    recall = tp / len(R) if R else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    # completeness per STRIDE category: matched reference threats / reference threats in that category
    per_stride = {}
    for c in STRIDE:
        in_cat = [ri for ri, r in enumerate(R) if c in r.stride]
        if in_cat:
            per_stride[c] = sum(1 for ri in in_cat if ri in used_r) / len(in_cat)
    # redundancy: fraction of generated threats that near-duplicate another generated threat
    dup = set()
    for (i, a), (j, b) in combinations(enumerate(G), 2):
        if _text_sim(a.text, b.text) >= cfg.redundancy_similarity and set(a.stride) & set(b.stride):
            dup.update((i, j))
    return {
        "matcher": asdict(cfg),
        "n_generated": len(G), "n_reference": len(R),
        "tp": tp, "fp": fp, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "completeness_per_stride": per_stride,
        "redundancy": (len(dup) / len(G)) if G else 0.0,
        "pairs": pairs,
        "unmatched_reference": [R[ri].id for ri in range(len(R)) if ri not in used_r],
        "unmatched_generated": [G[gi].id for gi in range(len(G)) if gi not in used_g],
    }


# --------------------------------------------------------------------------------------
# 3. DRAFT embedding-based matcher (v0.1) - needs a similarity matrix computed outside
# --------------------------------------------------------------------------------------

@dataclass
class EmbeddingMatchConfig:
    """DRAFT v0.1. sim = cosine of L2-normalised embeddings of "name. howItWorks/scenario"."""
    version: str = "embed-v0.1-draft"
    embedding_model: str = "gemini-embedding-001"
    dims: int = 768
    threshold: float = 0.75                 # provisional, to be calibrated on the adjudication sheet
    require_stride_overlap: bool = True
    redundancy_threshold: float = 0.90      # generated pairs above this are near-duplicates


def embed_text(t: Threat) -> str:
    vd = t.raw.get("vulnerabilityDetails") if isinstance(t.raw.get("vulnerabilityDetails"), dict) else {}
    body = vd.get("howItWorks") or t.raw.get("Scenario") or t.raw.get("description") or ""
    return f"{t.name}. {body}"[:1500]


def threat_level_metrics_embedding(generated: list[dict], ref: list[dict], sim: list[list[float]],
                                   gen_sim: list[list[float]] | None, cfg: EmbeddingMatchConfig) -> dict:
    """sim[gi][ri] = cosine(generated gi, reference ri); gen_sim[gi][gj] for redundancy (optional)."""
    G = [normalise_threat(t, i) for i, t in enumerate(generated)]
    R = [normalise_threat(t, i) for i, t in enumerate(ref)]

    def ok(g, r):
        return not cfg.require_stride_overlap or not g.stride or not r.stride or bool(set(g.stride) & set(r.stride))

    scored = sorted(((sim[gi][ri], gi, ri) for gi in range(len(G)) for ri in range(len(R)) if ok(G[gi], R[ri])), reverse=True)
    used_g, used_r, pairs = set(), set(), []
    for s, gi, ri in scored:                      # one-to-one, greedy
        if s < cfg.threshold:
            break
        if gi in used_g or ri in used_r:
            continue
        used_g.add(gi); used_r.add(ri); pairs.append({"generated": G[gi].id, "reference": R[ri].id, "cosine": round(s, 3)})
    # many-to-one view: a reference is covered if ANY generated threat passes; a generated threat is relevant if it
    # passes against ANY reference (generated models are typically finer-grained than the reference)
    covered_r = {ri for s, gi, ri in scored if s >= cfg.threshold}
    relevant_g = {gi for s, gi, ri in scored if s >= cfg.threshold}
    tp = len(pairs)
    p11 = tp / len(G) if G else 0.0; r11 = tp / len(R) if R else 0.0
    f11 = 2 * p11 * r11 / (p11 + r11) if p11 + r11 else 0.0
    p_any = len(relevant_g) / len(G) if G else 0.0; r_any = len(covered_r) / len(R) if R else 0.0
    per_stride = {}
    for c in STRIDE:
        in_cat = [ri for ri, r in enumerate(R) if c in r.stride]
        if in_cat:
            per_stride[c] = sum(1 for ri in in_cat if ri in covered_r) / len(in_cat)
    dup = set()
    if gen_sim:
        for i in range(len(G)):
            for j in range(i + 1, len(G)):
                if gen_sim[i][j] >= cfg.redundancy_threshold:
                    dup.update((i, j))
    best_per_ref = [max((sim[gi][ri] for gi in range(len(G))), default=0.0) for ri in range(len(R))]
    return {"matcher": asdict(cfg), "n_generated": len(G), "n_reference": len(R),
            "one_to_one": {"tp": tp, "fp": len(G) - tp, "fn": len(R) - tp, "precision": p11, "recall": r11, "f1": f11, "pairs": pairs},
            "any_match": {"precision": p_any, "recall": r_any},
            "completeness_per_stride": per_stride,
            "redundancy": (len(dup) / len(G)) if G else 0.0,
            "best_cosine_per_reference": [round(x, 3) for x in best_per_ref],
            "unmatched_reference": [R[ri].id for ri in range(len(R)) if ri not in covered_r]}


# --------------------------------------------------------------------------------------
# 4. Judge-based threat-level metrics (matching rule of 2026-11-27)
# --------------------------------------------------------------------------------------

@dataclass
class JudgeMatchConfig:
    """Matching rule: LLM-judge verdicts per (generated, reference) pair; `partial` is a separate outcome
    (partial is neither a true nor a false positive). Pairs outside the candidate prefilter count as "no"."""
    version: str = "judge-rule-v1-draft"
    judge_version: str = "judge-v1-draft"
    top_per_reference: int = 5        # candidate pairs: the k generated threats closest (cosine) to each reference threat
    top_per_generated: int = 2        # plus the k reference threats closest to each generated threat
    cosine_floor: float = 0.86        # plus every pair at or above this cosine (no calibration `yes` fell below 0.82)
    partial_weight_sensitivity: float = 0.5   # sensitivity row: partial counts as this much of a match on both sides


_ORDER = {"yes": 2, "partial": 1, "no": 0}


def _best(verdicts: dict[tuple[int, int], str | None], pairs) -> str:
    best = "no"
    for k in pairs:
        v = verdicts.get(k) or "no"
        if _ORDER[v] > _ORDER[best]:
            best = v
    return best


def threat_level_metrics_judge(generated: list[dict], ref: list[dict], verdicts: dict[tuple[int, int], str | None],
                               cfg: JudgeMatchConfig, n_judged: int | None = None) -> dict:
    """verdicts[(gi, ri)] in {"yes","partial","no",None}; a missing pair or None is treated as "no".

    Generated side (decided): best verdict yes = TP, no = FP, partial = neither (own share; excluded from precision).
    Reference side (reading to confirm): best verdict yes = covered, partial = partially covered, no = missed;
    main recall = covered / all reference; recall_excluding_partial = covered / (covered + missed)."""
    G = [normalise_threat(t, i) for i, t in enumerate(generated)]
    R = [normalise_threat(t, i) for i, t in enumerate(ref)]
    g_best = [_best(verdicts, [(gi, ri) for ri in range(len(R))]) for gi in range(len(G))]
    r_best = [_best(verdicts, [(gi, ri) for gi in range(len(G))]) for ri in range(len(R))]
    tp = sum(1 for v in g_best if v == "yes"); fp = sum(1 for v in g_best if v == "no"); gp = sum(1 for v in g_best if v == "partial")
    cov = sum(1 for v in r_best if v == "yes"); miss = sum(1 for v in r_best if v == "no"); rp = sum(1 for v in r_best if v == "partial")
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = cov / len(R) if R else 0.0
    recall_excl = cov / (cov + miss) if cov + miss else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    w = cfg.partial_weight_sensitivity
    p_sens = (tp + w * gp) / len(G) if G else 0.0
    r_sens = (cov + w * rp) / len(R) if R else 0.0
    f1_sens = 2 * p_sens * r_sens / (p_sens + r_sens) if p_sens + r_sens else 0.0
    # one-to-one variant: greedy on verdict strength, yes before partial; ties by order
    used_g, used_r, pairs11 = set(), set(), []
    for strength in ("yes",):
        for (gi, ri), v in sorted(verdicts.items()):
            if v == strength and gi not in used_g and ri not in used_r:
                used_g.add(gi); used_r.add(ri); pairs11.append({"generated": G[gi].id, "reference": R[ri].id})
    p11 = len(pairs11) / len(G) if G else 0.0; r11 = len(pairs11) / len(R) if R else 0.0
    f11 = 2 * p11 * r11 / (p11 + r11) if p11 + r11 else 0.0
    per_stride = {}
    for c in STRIDE:
        in_cat = [ri for ri, r in enumerate(R) if c in r.stride]
        if in_cat:
            per_stride[c] = sum(1 for ri in in_cat if r_best[ri] == "yes") / len(in_cat)
    return {"matcher": asdict(cfg), "n_generated": len(G), "n_reference": len(R),
            "n_pairs_judged": n_judged if n_judged is not None else sum(v is not None for v in verdicts.values()),
            "generated": {"tp": tp, "fp": fp, "partial": gp, "partial_share": (gp / len(G)) if G else 0.0},
            "reference": {"covered": cov, "partially_covered": rp, "missed": miss},
            "precision": precision, "recall": recall, "recall_excluding_partial": recall_excl, "f1": f1,
            "false_positives": fp,
            "sensitivity_partial_half": {"precision": p_sens, "recall": r_sens, "f1": f1_sens},
            "one_to_one": {"tp": len(pairs11), "precision": p11, "recall": r11, "f1": f11, "pairs": pairs11},
            "completeness_per_stride": per_stride,
            "generated_best_verdict": {G[gi].id: g_best[gi] for gi in range(len(G))},
            "reference_best_verdict": {R[ri].id: r_best[ri] for ri in range(len(R))},
            "missed_reference": [R[ri].id for ri in range(len(R)) if r_best[ri] == "no"]}
