"""Deterministic retriever: attaches catalog entries to system-graph nodes (`Node.knowledge`) and renders them for prompts.

Scoring per (node, entry): +3 per keyword found in the node's name / aws_service, +2 per keyword in its security_config or
handles_data, +1 if the entry's node_types contain the node type. Curated AWS and agent entries carry keywords; CWE, CAPEC
and ATT&CK entries are reached transitively through the `cwe` / `attack` references of the matched curated entries, so an
analyst sees the standard identifiers next to the concrete misconfiguration pattern. No LLM call; identical input gives
identical output, and the same function serves the single-agent ReAct baseline (decision D2).
"""
from __future__ import annotations

from dataclasses import dataclass, asdict

from ..agents.graph import SystemGraph, Node, norm_name
from .catalog import Catalog, Entry


@dataclass
class RetrieverConfig:
    version: str = "retriever-v1"
    max_direct_per_node: int = 4        # curated entries per node
    max_refs_per_node: int = 6          # CWE / ATT&CK / CAPEC ids reached through the curated entries
    min_score: int = 2
    max_render_chars: int = 9000        # cap on the prompt block

    def to_dict(self) -> dict:
        return asdict(self)


def _node_text(n: Node) -> tuple[str, str]:
    head = norm_name(f"{n.name} {n.aws_service or ''} {n.id}")
    body = norm_name(" ".join(n.security_config + n.handles_data))
    return head, body


def score(n: Node, e: Entry) -> int:
    head, body = _node_text(n)
    s = 0
    for k in e.keywords:
        kk = norm_name(k)
        if not kk:
            continue
        if kk in head:
            s += 3
        elif kk in body:
            s += 2
    if n.type in e.node_types:
        s += 1
    return s


class Retriever:
    def __init__(self, catalog: Catalog | None = None, cfg: RetrieverConfig | None = None, extra_entries: list[Entry] | None = None):
        self.catalog = catalog or Catalog()
        self.cfg = cfg or RetrieverConfig()
        for e in extra_entries or []:              # landscape updates (T3): new entries not in the committed catalogs
            self.catalog.entries[e.id] = e
        self.curated = [e for e in self.catalog.entries.values() if e.source in ("aws", "agent", "update")]

    def nodes_matching(self, g: SystemGraph, entries: list[Entry]) -> list[str]:
        """Node ids to which at least one of the given entries would attach (used by T3 to find affected nodes)."""
        return [n.id for n in g.nodes if any(score(n, e) >= self.cfg.min_score for e in entries)]

    def for_node(self, n: Node) -> list[Entry]:
        scored = sorted(((score(n, e), e) for e in self.curated), key=lambda t: (-t[0], t[1].id))
        direct = [e for s, e in scored if s >= self.cfg.min_score][: self.cfg.max_direct_per_node]
        if not direct and n.agentic:          # agentic nodes always get the taxonomy entries of their type
            direct = [e for e in self.curated if e.source == "agent" and n.type in e.node_types][: self.cfg.max_direct_per_node]
        return direct

    def refs_for(self, direct: list[Entry]) -> list[Entry]:
        out: list[Entry] = []
        for e in direct:
            for rid in e.cwe + e.attack + e.capec:
                r = self.catalog.get(rid)
                if r and r not in out:
                    out.append(r)
        return out[: self.cfg.max_refs_per_node]

    def attach(self, g: SystemGraph) -> dict:
        """Fill Node.knowledge with entry ids. Returns a summary for the run record."""
        hits = {}
        for n in g.nodes:
            direct = self.for_node(n)
            refs = self.refs_for(direct)
            n.knowledge = [e.id for e in direct] + [r.id for r in refs if r.id not in {e.id for e in direct}]
            hits[n.id] = len(n.knowledge)
        return {"retriever": self.cfg.to_dict(), "catalog_versions": self.catalog.versions(), "nodes_with_knowledge": sum(1 for v in hits.values() if v),
                "entries_attached": sum(hits.values())}

    def render(self, g: SystemGraph) -> str:
        """Prompt block: per node, the attached entries on one line each, within the character cap."""
        lines = ["Knowledge attached to the system graph (reference identifiers and known weakness patterns; use them to ground and label threats, do not invent others):"]
        for n in g.nodes:
            if not n.knowledge:
                continue
            lines.append(f"\n[{n.name} ({n.type})]")
            for eid in n.knowledge:
                e = self.catalog.get(eid)
                if e:
                    lines.append("  - " + e.one_line())
        text = "\n".join(lines)
        if len(text) > self.cfg.max_render_chars:
            text = text[: self.cfg.max_render_chars] + "\n  ... (knowledge block truncated)"
        return text
