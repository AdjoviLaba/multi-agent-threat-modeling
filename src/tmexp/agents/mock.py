"""Role-aware mock provider for the multi-agent pipeline (no API calls).

mock-ma-oracle: the architect returns a system model built from the reference threats' components; each analyst returns
the reference threats of its categories (so the final model should equal the reference: P = R = 1 with an exact matcher);
the chain analyst returns nothing; the critic keeps everything; the mitigator returns the reference recommendations.
mock-ma-gaps: same, but the initial analysts withhold every second threat; the adaptive refinement must recover them."""
from __future__ import annotations

import json

from ..llm import Completion
from ..schema import norm_stride


class MockAgentProvider:
    def __init__(self, mode: str, reference: list[dict] | None = None):
        self.mode, self.reference = mode, reference or []
        self.role, self.bb = None, None

    def set_role(self, role: str, bb) -> None:
        self.role, self.bb = role, bb

    def _text(self) -> str:
        ref = self.reference
        if self.role == "architect":
            comps = sorted({c for t in ref for c in (t.get("affectedComponents") or [])})
            nodes = [{"id": f"c{i}", "name": c, "type": "storage" if i % 2 else "compute", "handles_data": ["data"], "asset_value": "high" if i == 0 else "medium",
                      "evidence": ["mock"]} for i, c in enumerate(comps)]
            edges = [{"id": f"e{i}", "source": f"c{i}", "target": f"c{i + 1}", "type": "data_flow", "protocol": "HTTPS", "authenticated": True}
                     for i in range(len(comps) - 1)]
            return json.dumps({"nodes": nodes, "edges": edges, "trust_boundaries": [{"name": "vpc", "nodes": [n["id"] for n in nodes], "exposure": "vpc"}],
                               "entry_points": [f"c{i}" for i in range(min(2, len(comps)))], "existing_controls": [], "assumptions": ["mock"]})
        if self.role.startswith("analyst["):
            cats = set(self.role[len("analyst["):-1].split(","))
            known = {c.threat.get("threatName") for c in self.bb.active()}
            mine = [t for t in ref if {norm_stride(s) for s in (t.get("frameworks") or {}).get("stride", [])} & cats
                    and t.get("threatName") not in known]
            if self.mode == "mock-ma-gaps" and not any(c.round > 0 for c in self.bb.candidates) and self.bb.rounds_run == 0:
                # initial pass: withhold every second threat; refinement rounds (focus given) return the rest
                focus_round = any(call.round > 0 for call in self.bb.calls)
                if not focus_round:
                    mine = mine[::2]
            out = []
            for t in mine:
                t = {k: v for k, v in t.items() if k not in ("recommendations", "threatID", "awsSpecificConsiderations")}
                out.append(t)
            return json.dumps(out)
        if self.role in ("chain_analyst", "attack_path_analyst"):
            return "[]"
        if self.role == "agentic_analyst":
            return json.dumps([{"threatName": "Indirect prompt injection via retrieved documents", "affectedComponents": [n["name"] for n in self.bb.graph.agentic_subgraph()["nodes"][:2]],
                                "frameworks": {"stride": ["Tampering"]}, "cwe": "CWE-77", "vulnerabilityDetails": {"howItWorks": "mock"}, "evidence": ["mock"]}])
        if self.role == "critic":
            return json.dumps([{"threatID": c.id, "verdict": "keep", "reason": "mock", "evidence_ok": True}
                               for c in self.bb.candidates if c.status == "candidate"])
        if self.role == "adequacy_checker":
            return json.dumps({"verdict": "adequate", "reason": "mock", "missing": None, "concrete": True})
        if self.role == "mitigator":
            by_name = {t.get("threatName"): t for t in ref}
            return json.dumps([{"threatID": c.id, "recommendations": (by_name.get(c.threat.get("threatName")) or {}).get("recommendations", [])}
                               for c in self.bb.kept()])
        return "[]"

    def complete(self, prompt: str, **_) -> Completion:
        return Completion(text=self._text(), model=self.mode, stop_reason="end_turn", stop_details=None, input_tokens=None,
                          output_tokens=None, cache_read_input_tokens=None, latency_s=0.0, request_id=None)
