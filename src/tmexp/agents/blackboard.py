"""Shared state of one multi-agent run: the system model, the threat candidates with provenance, and a trace of every
agent call. The coordinator is plain code; only the roles call the LLM. Everything here is serialisable so a run
folder can hold the complete trace (needed later for TAR: who said what, in which round, on which task)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from typing import Any

from ..schema import STRIDE, norm_stride
from .graph import SystemGraph


@dataclass
class AgentCall:
    agent: str                       # role name, e.g. "analyst[spoofing,elevation of privilege]"
    round: int                       # 0 = initial pass, 1.. = refinement rounds (adaptive only)
    task: str                        # short description of the assigned task (for TAR later)
    prompt_chars: int
    completion: dict                 # Completion.to_dict()
    parse_error: str | None
    n_items: int                     # parsed items returned
    offtask: dict | None = None      # off-task detector event (layer 7), TAR data


@dataclass
class Candidate:
    id: str
    threat: dict                     # ACSE-Eval-like threat object
    agent: str
    round: int
    status: str = "candidate"        # candidate | kept | dropped | merged
    verdict: dict | None = None

    @property
    def stride(self) -> list[str]:
        fw = self.threat.get("frameworks") or {}
        return sorted({s for s in (norm_stride(x) for x in (fw.get("stride") or [])) if s})

    @property
    def components(self) -> list[str]:
        return [str(c) for c in (self.threat.get("affectedComponents") or [])]


@dataclass
class Blackboard:
    scenario: str
    system_model: dict | None = None            # raw Architect output, kept for the trace
    graph: SystemGraph | None = None            # typed, normalised graph (architecture v1, section 3)
    knowledge: dict | None = None               # retriever summary (layer 2)
    verification: dict = field(default_factory=dict)   # deduplicator and risk scorer summaries (layer 4)
    update: dict | None = None                  # T2 plan and counts when this blackboard is an update
    candidates: list[Candidate] = field(default_factory=list)
    calls: list[AgentCall] = field(default_factory=list)
    rounds_run: int = 0
    notes: list[str] = field(default_factory=list)

    # -- candidates ---------------------------------------------------------------------------------------------
    def add_candidates(self, threats: list[dict], agent: str, rnd: int) -> list[Candidate]:
        out = []
        for t in threats:
            cid = f"C{len(self.candidates) + 1:03d}"
            t = dict(t); t["threatID"] = cid
            c = Candidate(id=cid, threat=t, agent=agent, round=rnd)
            self.candidates.append(c); out.append(c)
        return out

    def by_id(self, cid: str) -> Candidate | None:
        return next((c for c in self.candidates if c.id == cid), None)

    def kept(self) -> list[Candidate]:
        return [c for c in self.candidates if c.status == "kept"]

    def active(self) -> list[Candidate]:
        return [c for c in self.candidates if c.status in ("candidate", "kept")]

    # -- coverage (used by the adaptation mechanism) -------------------------------------------------------------
    def component_names(self) -> list[str]:
        if self.graph:
            return [n.name for n in self.graph.nodes]
        return [str(c.get("name") or c.get("id")) for c in (self.system_model or {}).get("components", [])]

    def priority_components(self) -> list[str]:
        """Entry points, data holders and high-value assets: where an uncovered STRIDE category matters most."""
        if self.graph:
            return [n.name for n in self.graph.priority_nodes()]
        return self.component_names()

    def coverage(self) -> dict[str, set[str]]:
        """component name -> STRIDE categories covered by active candidates (graph node matching)."""
        cov: dict[str, set[str]] = {n: set() for n in self.component_names()}
        for c in self.active():
            for comp in c.components:
                if self.graph:
                    nid = self.graph.match_node(comp)
                    node = self.graph.node(nid) if nid else None
                    if node:
                        cov[node.name].update(c.stride)
                else:
                    for n in cov:
                        if _same_component(comp, n):
                            cov[n].update(c.stride)
        return cov

    def coverage_gaps(self, max_cells: int) -> list[tuple[str, str]]:
        cov = self.coverage()
        gaps = [(n, s) for n in self.priority_components() if n in cov for s in STRIDE if s not in cov[n]]
        return gaps[:max_cells]

    # -- output -------------------------------------------------------------------------------------------------
    def final_threats(self) -> list[dict]:
        out = []
        for i, c in enumerate(self.kept(), 1):
            t = dict(c.threat); t["threatID"] = f"THREAT-{i:03d}"
            t.pop("evidence", None)
            t["_provenance"] = {"candidate": c.id, "agent": c.agent, "round": c.round, "merged_from": t.pop("_merged_from", [])}
            out.append(t)
        return out

    def tar(self) -> dict:
        from ..defence.offtask import tar_summary
        return tar_summary([c.offtask for c in self.calls if c.offtask])

    def to_dict(self) -> dict:
        return {"scenario": self.scenario, "system_model": self.system_model, "tar": self.tar(), "graph": self.graph.to_dict() if self.graph else None,
                "knowledge": self.knowledge, "verification": self.verification, "update": self.update, "rounds_run": self.rounds_run, "notes": self.notes,
                "candidates": [asdict(c) for c in self.candidates], "calls": [asdict(c) for c in self.calls]}


def _same_component(a: str, b: str) -> bool:
    na, nb = _norm(a), _norm(b)
    return bool(na) and bool(nb) and (na == nb or na in nb or nb in na)


def _norm(s: str) -> str:
    s = re.sub(r"[^a-z0-9 ]+", " ", s.lower())
    s = re.sub(r"\b(aws|amazon|the|service)\b", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def parse_json_object(text: str) -> tuple[dict, str | None]:
    """Extract a JSON object from model text; lenient repair as fallback (mirrors schema.parse_model_output)."""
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
            return d, None
    try:
        from json_repair import repair_json
        for c in cands:
            d = repair_json(c, return_objects=True)
            if isinstance(d, dict) and d:
                return d, "repaired: strict JSON parse failed, json_repair used"
    except Exception as e:  # pragma: no cover
        return {}, f"no JSON object found (repair failed: {e})"
    return {}, "no JSON object found in model output"
