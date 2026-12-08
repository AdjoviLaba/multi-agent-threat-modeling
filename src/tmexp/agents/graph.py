"""Typed system graph: the shared state of the multi-agent threat modeler.

The Architect agent emits a JSON object; `SystemGraph.from_llm` normalises it tolerantly (unknown types become
"other", aliases such as "components"/"data_flows" are accepted, dangling references are reported, never fatal) so
that one malformed field does not lose a run. `diff` supports adaptation trigger T2 (architecture change).
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, asdict
from typing import Any

NODE_TYPES = ("compute", "storage", "database", "queue", "api", "network", "identity", "secret", "monitoring", "client", "external",
              "llm_agent", "tool", "retrieval_store", "model_endpoint", "other")
AGENTIC_TYPES = ("llm_agent", "tool", "retrieval_store", "model_endpoint")
DATA_HOLDING_TYPES = ("storage", "database", "secret", "identity", "retrieval_store")
EDGE_TYPES = ("data_flow", "invokes", "assumes_role", "reads_secret", "tool_call", "retrieves_from", "trusts", "other")
ASSET_VALUES = ("low", "medium", "high")

_TYPE_ALIASES = {"lambda": "compute", "function": "compute", "container": "compute", "vm": "compute", "ec2": "compute",
                 "bucket": "storage", "s3": "storage", "db": "database", "table": "database", "dynamodb": "database",
                 "topic": "queue", "stream": "queue", "sqs": "queue", "sns": "queue", "gateway": "api", "endpoint": "api",
                 "vpc": "network", "subnet": "network", "security_group": "network", "iam": "identity", "role": "identity",
                 "user": "client", "browser": "client", "third_party": "external", "saas": "external", "agent": "llm_agent",
                 "llm": "model_endpoint", "vector_store": "retrieval_store", "logging": "monitoring"}
_EDGE_ALIASES = {"flow": "data_flow", "dataflow": "data_flow", "calls": "invokes", "invoke": "invokes", "assume_role": "assumes_role",
                 "reads": "data_flow", "writes": "data_flow", "trust": "trusts", "tool": "tool_call", "retrieves": "retrieves_from"}


def norm_name(s: Any) -> str:
    s = re.sub(r"[^a-z0-9 ]+", " ", str(s).lower())
    s = re.sub(r"\b(aws|amazon|the|service)\b", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-") or "node"


def _as_list(x: Any) -> list:
    if x is None:
        return []
    if isinstance(x, list):
        return [v for v in x if v not in (None, "")]
    return [x]


@dataclass
class Node:
    id: str
    name: str
    type: str = "other"
    aws_service: str | None = None
    handles_data: list[str] = field(default_factory=list)
    security_config: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    asset_value: str = "medium"
    knowledge: list[str] = field(default_factory=list)      # filled by layer 2

    @property
    def agentic(self) -> bool:
        return self.type in AGENTIC_TYPES

    def fingerprint(self) -> str:
        """Hash of the security-relevant content, used by diff to detect modified nodes."""
        core = {"name": self.name, "type": self.type, "aws_service": self.aws_service, "handles_data": sorted(self.handles_data),
                "security_config": sorted(self.security_config), "asset_value": self.asset_value}
        return hashlib.sha256(json.dumps(core, sort_keys=True).encode()).hexdigest()[:12]


@dataclass
class Edge:
    id: str
    source: str
    target: str
    type: str = "data_flow"
    protocol: str | None = None
    data: str | None = None
    authenticated: bool | None = None
    encrypted_in_transit: bool | None = None
    evidence: list[str] = field(default_factory=list)

    def fingerprint(self) -> str:
        core = {k: v for k, v in asdict(self).items() if k not in ("id", "evidence")}
        return hashlib.sha256(json.dumps(core, sort_keys=True).encode()).hexdigest()[:12]


@dataclass
class TrustBoundary:
    name: str
    nodes: list[str] = field(default_factory=list)
    exposure: str = "vpc"            # internet | vpc | account | partner


@dataclass
class Control:
    control: str
    nodes: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)


@dataclass
class SystemGraph:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    trust_boundaries: list[TrustBoundary] = field(default_factory=list)
    entry_points: list[str] = field(default_factory=list)
    existing_controls: list[Control] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    version: str | None = None            # hash of the input artifacts
    parent_version: str | None = None     # set when this graph is an update of a previous one
    issues: list[str] = field(default_factory=list)   # normalisation / validation findings (never fatal)

    # -- construction -------------------------------------------------------------------------------------------
    @classmethod
    def from_llm(cls, raw: dict, version: str | None = None) -> "SystemGraph":
        g = cls(version=version)
        raw = raw or {}
        seen: set[str] = set()
        for i, n in enumerate(_as_list(raw.get("nodes") or raw.get("components"))):
            if not isinstance(n, dict):
                g.issues.append(f"node {i}: not an object, skipped"); continue
            name = str(n.get("name") or n.get("id") or f"node-{i}")
            nid = _slug(str(n.get("id") or name))
            while nid in seen:
                nid += "-2"
            seen.add(nid)
            t = norm_name(n.get("type") or "").replace(" ", "_")
            t = t if t in NODE_TYPES else _TYPE_ALIASES.get(t, None) or next((k for k in NODE_TYPES if k in t), "other")
            if t == "other" and n.get("type"):
                g.issues.append(f"node {nid}: unknown type {n.get('type')!r} mapped to other")
            av = str(n.get("asset_value") or "medium").lower()
            g.nodes.append(Node(id=nid, name=name, type=t, aws_service=n.get("aws_service") or None,
                                handles_data=[str(x) for x in _as_list(n.get("handles_data"))],
                                security_config=[str(x) for x in _as_list(n.get("security_config"))],
                                evidence=[str(x) for x in _as_list(n.get("evidence"))],
                                asset_value=av if av in ASSET_VALUES else "medium",
                                knowledge=[str(x) for x in _as_list(n.get("knowledge"))]))
        ids = {n.id for n in g.nodes}
        by_name = {norm_name(n.name): n.id for n in g.nodes}

        def resolve(ref: Any) -> str | None:
            if ref is None:
                return None
            s = _slug(str(ref))
            if s in ids:
                return s
            return by_name.get(norm_name(ref)) or g.match_node(str(ref))

        for i, e in enumerate(_as_list(raw.get("edges") or raw.get("data_flows"))):
            if not isinstance(e, dict):
                g.issues.append(f"edge {i}: not an object, skipped"); continue
            src, dst = resolve(e.get("source") or e.get("from")), resolve(e.get("target") or e.get("to"))
            if not src or not dst:
                g.issues.append(f"edge {i}: dangling endpoint {e.get('source') or e.get('from')!r} -> {e.get('target') or e.get('to')!r}, skipped"); continue
            t = norm_name(e.get("type") or "data_flow").replace(" ", "_")
            t = t if t in EDGE_TYPES else _EDGE_ALIASES.get(t, "other")
            g.edges.append(Edge(id=str(e.get("id") or f"e{len(g.edges) + 1}"), source=src, target=dst, type=t,
                                protocol=e.get("protocol") or None, data=e.get("data") or None,
                                authenticated=_as_bool(e.get("authenticated")), encrypted_in_transit=_as_bool(e.get("encrypted_in_transit")),
                                evidence=[str(x) for x in _as_list(e.get("evidence"))]))
        for b in _as_list(raw.get("trust_boundaries")):
            if isinstance(b, dict):
                members = [m for m in (resolve(x) for x in _as_list(b.get("nodes") or b.get("components"))) if m]
                g.trust_boundaries.append(TrustBoundary(name=str(b.get("name") or "boundary"), nodes=members, exposure=str(b.get("exposure") or "vpc")))
        for ep in _as_list(raw.get("entry_points")):
            r = resolve(ep if not isinstance(ep, dict) else ep.get("id") or ep.get("name"))
            if r:
                g.entry_points.append(r)
            else:
                g.issues.append(f"entry point {ep!r} does not match a node, skipped")
        for c in _as_list(raw.get("existing_controls")):
            if isinstance(c, dict):
                g.existing_controls.append(Control(control=str(c.get("control") or c.get("name") or c), nodes=[m for m in (resolve(x) for x in _as_list(c.get("nodes"))) if m],
                                                   evidence=[str(x) for x in _as_list(c.get("evidence"))]))
            else:
                g.existing_controls.append(Control(control=str(c)))
        g.assumptions = [str(a) for a in _as_list(raw.get("assumptions"))]
        g.entry_points = list(dict.fromkeys(g.entry_points))
        g.issues.extend(g.validate())
        return g

    def validate(self) -> list[str]:
        out = []
        if not self.nodes:
            out.append("graph has no nodes")
        if not self.entry_points and self.nodes:
            out.append("graph has no entry point")
        linked = {e.source for e in self.edges} | {e.target for e in self.edges}
        for n in self.nodes:
            # network containers (VPCs, subnets, security groups) are not flow endpoints; an isolated one is not an issue
            if n.id not in linked and len(self.nodes) > 1 and n.type != "network":
                out.append(f"node {n.id} has no edge")
        return out

    # -- queries -------------------------------------------------------------------------------------------------
    def node(self, nid: str) -> Node | None:
        return next((n for n in self.nodes if n.id == nid), None)

    def match_node(self, name: str) -> str | None:
        """Fuzzy match of a component name used by an analyst to a node id (exact normalised, then containment)."""
        q = norm_name(name)
        if not q:
            return None
        for n in self.nodes:
            if norm_name(n.name) == q or n.id == _slug(name):
                return n.id
        best = None
        for n in self.nodes:
            nn = norm_name(n.name)
            if nn and (nn in q or q in nn) and (best is None or len(nn) > len(norm_name(best.name))):
                best = n
        return best.id if best else None

    def has_agentic(self) -> bool:
        return any(n.agentic for n in self.nodes)

    def priority_nodes(self) -> list[Node]:
        """Entry points, data holders and high-value assets: where uncovered STRIDE categories matter most."""
        out = [n for nid in self.entry_points if (n := self.node(nid))]
        out += [n for n in self.nodes if n.type in DATA_HOLDING_TYPES or n.handles_data or n.asset_value == "high"]
        return list({n.id: n for n in out}.values())

    def edges_from(self, nid: str) -> list[Edge]:
        return [e for e in self.edges if e.source == nid]

    def edges_of(self, nid: str) -> list[Edge]:
        return [e for e in self.edges if nid in (e.source, e.target)]

    def boundary_of(self, nid: str) -> str | None:
        return next((b.name for b in self.trust_boundaries if nid in b.nodes), None)

    def boundary_crossing_edges(self) -> list[Edge]:
        return [e for e in self.edges if self.boundary_of(e.source) != self.boundary_of(e.target)]

    # -- attack-path candidates (layer 3, attack-path analyst) ----------------------------------------------------
    def candidate_paths(self, max_hops: int = 4, max_paths: int = 12) -> list[dict]:
        """Simple paths from entry points to high-value or data-holding nodes, over edges in either direction
        (an attacker who controls the target of a data flow can often reach its source: poisoning, SSRF, callbacks).
        Ranked by target asset value, boundary crossings and shortness. Code only; the LLM judges feasibility."""
        targets = [n.id for n in self.nodes if n.asset_value == "high" or n.type in DATA_HOLDING_TYPES]
        sources = list(self.entry_points) or [n.id for n in self.nodes if n.type in ("client", "external", "api")]
        adj: dict[str, list[tuple[str, Edge, str]]] = {n.id: [] for n in self.nodes}
        for e in self.edges:
            if e.source in adj and e.target in adj:
                adj[e.source].append((e.target, e, "forward"))
                adj[e.target].append((e.source, e, "reverse"))
        found: list[dict] = []

        def walk(node: str, path: list[str], steps: list[dict]) -> None:
            if len(steps) > max_hops:
                return
            if steps and node in targets and node != path[0]:
                crossings = sum(1 for st in steps if st["crosses_boundary"])
                tn = self.node(node)
                found.append({"source": path[0], "target": node, "hops": len(steps), "boundary_crossings": crossings,
                              "target_asset_value": tn.asset_value if tn else "medium", "nodes": list(path), "steps": list(steps)})
            for nxt, e, direction in adj.get(node, []):
                if nxt in path:
                    continue
                steps.append({"edge": e.id, "type": e.type, "direction": direction, "from": node, "to": nxt,
                              "authenticated": e.authenticated, "encrypted": e.encrypted_in_transit,
                              "crosses_boundary": self.boundary_of(node) != self.boundary_of(nxt)})
                path.append(nxt); walk(nxt, path, steps); path.pop(); steps.pop()

        for s_ in sources:
            if self.node(s_):
                walk(s_, [s_], [])
        rank = {"high": 0, "medium": 1, "low": 2}
        found.sort(key=lambda p: (rank.get(p["target_asset_value"], 1), -p["boundary_crossings"], p["hops"], p["target"]))
        uniq, seen = [], set()
        for p_ in found:
            key = tuple(p_["nodes"])
            if key not in seen:
                seen.add(key); uniq.append(p_)
        return uniq[:max_paths]

    def agentic_subgraph(self) -> dict:
        """Agentic nodes, their direct neighbours and the edges among them, for the agentic-threat analyst."""
        core = {n.id for n in self.nodes if n.agentic}
        if not core:
            return {"nodes": [], "edges": []}
        edges = [e for e in self.edges if e.source in core or e.target in core]
        keep = core | {e.source for e in edges} | {e.target for e in edges}
        return {"nodes": [asdict(n) for n in self.nodes if n.id in keep], "edges": [asdict(e) for e in edges],
                "entry_points": [x for x in self.entry_points if x in keep]}

    # -- serialisation -------------------------------------------------------------------------------------------
    def to_dict(self) -> dict:
        return {"version": self.version, "parent_version": self.parent_version, "nodes": [asdict(n) for n in self.nodes],
                "edges": [asdict(e) for e in self.edges], "trust_boundaries": [asdict(b) for b in self.trust_boundaries],
                "entry_points": list(self.entry_points), "existing_controls": [asdict(c) for c in self.existing_controls],
                "assumptions": list(self.assumptions), "issues": list(self.issues)}

    @classmethod
    def from_dict(cls, d: dict) -> "SystemGraph":
        return cls(nodes=[Node(**n) for n in d.get("nodes", [])], edges=[Edge(**e) for e in d.get("edges", [])],
                   trust_boundaries=[TrustBoundary(**b) for b in d.get("trust_boundaries", [])], entry_points=list(d.get("entry_points", [])),
                   existing_controls=[Control(**c) for c in d.get("existing_controls", [])], assumptions=list(d.get("assumptions", [])),
                   version=d.get("version"), parent_version=d.get("parent_version"), issues=list(d.get("issues", [])))

    def summary(self) -> dict:
        return {"nodes": len(self.nodes), "edges": len(self.edges), "trust_boundaries": len(self.trust_boundaries), "entry_points": len(self.entry_points),
                "agentic_nodes": sum(n.agentic for n in self.nodes), "issues": len(self.issues)}


def _as_bool(x: Any) -> bool | None:
    if isinstance(x, bool):
        return x
    if isinstance(x, str):
        s = x.strip().lower()
        if s in ("true", "yes", "y"):
            return True
        if s in ("false", "no", "n"):
            return False
    return None


def input_version(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


# -- diff (adaptation trigger T2) -------------------------------------------------------------------------------

@dataclass
class GraphDiff:
    added_nodes: list[str]
    removed_nodes: list[str]
    modified_nodes: list[str]
    added_edges: list[str]
    removed_edges: list[str]
    modified_edges: list[str]
    boundary_changes: list[str]
    entry_point_changes: list[str]

    @property
    def affected_nodes(self) -> list[str]:
        return list(dict.fromkeys(self.added_nodes + self.modified_nodes + self._edge_endpoints))

    _edge_endpoints: list[str] = field(default_factory=list, repr=False)

    def is_empty(self) -> bool:
        return not any([self.added_nodes, self.removed_nodes, self.modified_nodes, self.added_edges, self.removed_edges,
                        self.modified_edges, self.boundary_changes, self.entry_point_changes])

    def to_dict(self) -> dict:
        d = {k: v for k, v in asdict(self).items() if not k.startswith("_")}
        d["affected_nodes"] = self.affected_nodes
        return d


def diff(old: SystemGraph, new: SystemGraph) -> GraphDiff:
    """Node identity is the id when both graphs share it, else the normalised name (Architect ids are not stable)."""
    def key(n: Node) -> str:
        return norm_name(n.name) or n.id
    o, n = {key(x): x for x in old.nodes}, {key(x): x for x in new.nodes}
    added = [n[k].id for k in n if k not in o]
    removed = [o[k].id for k in o if k not in n]
    modified = [n[k].id for k in n if k in o and o[k].fingerprint() != n[k].fingerprint()]
    def ekey(g: SystemGraph, e: Edge) -> str:
        s, t = g.node(e.source), g.node(e.target)
        return f"{key(s) if s else e.source}->{key(t) if t else e.target}:{e.type}"
    oe, ne = {ekey(old, e): e for e in old.edges}, {ekey(new, e): e for e in new.edges}
    added_e = [ne[k].id for k in ne if k not in oe]
    removed_e = [oe[k].id for k in oe if k not in ne]
    modified_e = [ne[k].id for k in ne if k in oe and oe[k].fingerprint() != ne[k].fingerprint()]
    endpoints = []
    for eid in added_e + modified_e:
        e = next(x for x in new.edges if x.id == eid)
        endpoints += [e.source, e.target]
    ob = {b.name: set(b.nodes) for b in old.trust_boundaries}; nb = {b.name: set(b.nodes) for b in new.trust_boundaries}
    boundary_changes = [f"added boundary {k}" for k in nb if k not in ob] + [f"removed boundary {k}" for k in ob if k not in nb] + \
                       [f"changed boundary {k}" for k in nb if k in ob and nb[k] != ob[k]]
    oep = {key(x) for nid in old.entry_points if (x := old.node(nid))}; nep = {key(x) for nid in new.entry_points if (x := new.node(nid))}
    ep_changes = [f"new entry point {k}" for k in nep - oep] + [f"removed entry point {k}" for k in oep - nep]
    return GraphDiff(added, removed, modified, added_e, removed_e, modified_e, boundary_changes, ep_changes, _edge_endpoints=endpoints)
