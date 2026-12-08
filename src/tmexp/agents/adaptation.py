"""Adaptation trigger T2, architecture change (architecture v1, section 5).

Given the previous run's final threats and system graph, and a new version of the input, the coordinator builds the new
graph, diffs it, classifies every previous threat as carried (untouched nodes), stale (touches an added, modified or
re-wired node: re-verified by the critic) or retired (touches a node that no longer exists), and re-analyses only the
affected nodes and the paths through them. The non-adaptive variant simply re-runs the full fixed pipeline on the new input.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict

import difflib
import re

from ..schema import STRIDE
from .graph import GraphDiff, SystemGraph, diff, norm_name


def changed_lines(old_text: str, new_text: str) -> list[str]:
    """Lines added, removed or replaced between two versions of the input (unified diff hunks, context excluded)."""
    out = []
    for line in difflib.unified_diff(old_text.splitlines(), new_text.splitlines(), lineterm="", n=0):
        if (line.startswith("+") or line.startswith("-")) and not line.startswith(("+++", "---")):
            out.append(line[1:])
    return out


_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9]{3,}")


def _tokens(s: str) -> set[str]:
    return {t.lower() for t in _TOKEN.findall(s or "")}


def nodes_touched_by_text(g: SystemGraph, lines: list[str]) -> list[str]:
    """Node ids whose name, id or evidence shares an identifier-like token with the changed lines (construct ids such as
    VdiWorkloadSg appear verbatim in the Architect's evidence). Generic tokens are ignored."""
    changed = set().union(*[_tokens(l) for l in lines]) if lines else set()
    generic = {"this", "const", "that", "with", "from", "true", "false", "null", "allow", "string", "name", "value", "description", "props", "stack", "scope"}
    changed -= generic
    hit = []
    for n in g.nodes:
        toks = (_tokens(n.name) | _tokens(n.id) | set().union(*[_tokens(e) for e in n.evidence]) if n.evidence else _tokens(n.name) | _tokens(n.id)) - generic
        if toks & changed:
            hit.append(n.id)
    return hit


@dataclass
class UpdatePlan:
    diff: dict
    affected_nodes: list[str]            # new-graph node ids to re-analyse
    removed_nodes: list[str]             # old-graph node ids that disappeared
    carried: list[dict] = field(default_factory=list)
    stale: list[dict] = field(default_factory=list)
    retired: list[dict] = field(default_factory=list)
    focus_cells: list[tuple[str, str]] = field(default_factory=list)   # (node name, STRIDE category)

    def is_empty(self) -> bool:
        return not self.affected_nodes and not self.removed_nodes

    def to_dict(self) -> dict:
        d = asdict(self)
        for k in ("carried", "stale", "retired"):
            d[k] = [t.get("threatName") for t in d[k]]
        return d


def _node_names(g: SystemGraph, ids: list[str]) -> set[str]:
    return {norm_name(g.node(i).name) for i in ids if g.node(i)}


def plan_update(old: SystemGraph, new: SystemGraph, previous_threats: list[dict], old_text: str | None = None, new_text: str | None = None,
                max_affected: int | None = None) -> UpdatePlan:
    """Affected nodes = nodes added in the new graph + nodes named in the textual diff of the input (when both texts are
    given). The graph's fingerprint-based "modified" set is NOT used: the Architect's wording varies between runs, so it
    would mark everything as changed. Removed nodes come from the graph diff by name."""
    d: GraphDiff = diff(old, new)
    affected = list(d.added_nodes)
    text_hits: list[str] = []
    if old_text is not None and new_text is not None:
        lines = changed_lines(old_text, new_text)
        text_hits = nodes_touched_by_text(new, lines)
        for nid in text_hits:
            if nid not in affected:
                affected.append(nid)
        # edges that touch an affected node pull in their other endpoint only if that endpoint is also new
    else:  # no input texts: fall back to the graph diff (noisier)
        for nid in d.modified_nodes + d._edge_endpoints:
            if nid not in affected:
                affected.append(nid)
    if max_affected is not None:
        affected = affected[:max_affected]
    removed_names = _node_names(old, d.removed_nodes)
    affected_names = _node_names(new, affected)
    plan = UpdatePlan(diff=dict(d.to_dict(), text_hits=text_hits), affected_nodes=affected, removed_nodes=list(d.removed_nodes))
    for t in previous_threats:
        comps = [str(c) for c in (t.get("affectedComponents") or [])]
        mapped_new = [new.match_node(c) for c in comps]
        touches_removed = any(nid is None and (norm_name(c) in removed_names or old.match_node(c) in d.removed_nodes) for c, nid in zip(comps, mapped_new))
        touches_affected = any(nid in affected for nid in mapped_new if nid) or any(norm_name(c) in affected_names for c in comps)
        if touches_removed:
            plan.retired.append(t)
        elif touches_affected:
            plan.stale.append(t)
        else:
            plan.carried.append(t)
    plan.focus_cells = [(new.node(nid).name, s_) for nid in affected if new.node(nid) for s_ in STRIDE]
    return plan
