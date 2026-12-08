import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tmexp.acse_eval import Scenario  # noqa: E402
from tmexp.agents.blackboard import Blackboard  # noqa: E402
from tmexp.agents.coordinator import Coordinator, MultiAgentConfig  # noqa: E402
from tmexp.agents.graph import SystemGraph  # noqa: E402
from tmexp.llm import Completion  # noqa: E402

GRAPH = {"nodes": [
    {"id": "web", "name": "Web Client", "type": "client"},
    {"id": "api", "name": "Public API", "type": "api", "asset_value": "medium"},
    {"id": "fn", "name": "Order Function", "type": "compute"},
    {"id": "db", "name": "Orders Table", "type": "database", "handles_data": ["PII"], "asset_value": "high"},
    {"id": "role", "name": "Admin Role", "type": "identity", "asset_value": "high"},
    {"id": "logs", "name": "Logs", "type": "monitoring"},
], "edges": [
    {"id": "e1", "source": "web", "target": "api", "type": "data_flow", "authenticated": False},
    {"id": "e2", "source": "api", "target": "fn", "type": "invokes"},
    {"id": "e3", "source": "fn", "target": "db", "type": "data_flow", "encrypted_in_transit": True},
    {"id": "e4", "source": "fn", "target": "role", "type": "assumes_role"},
    {"id": "e5", "source": "fn", "target": "logs", "type": "data_flow"},
], "trust_boundaries": [{"name": "internet", "nodes": ["web"], "exposure": "internet"}, {"name": "account", "nodes": ["api", "fn", "db", "role", "logs"], "exposure": "account"}],
    "entry_points": ["web"]}


def test_candidate_paths_reach_high_value_nodes_and_are_ranked():
    g = SystemGraph.from_llm(GRAPH)
    paths = g.candidate_paths(max_hops=4, max_paths=10)
    targets = [p["target"] for p in paths]
    assert "db" in targets and "role" in targets and "logs" not in targets
    assert paths[0]["target_asset_value"] == "high" and paths[0]["boundary_crossings"] >= 1
    p = next(p for p in paths if p["target"] == "db")
    assert p["nodes"] == ["web", "api", "fn", "db"] and [s["edge"] for s in p["steps"]] == ["e1", "e2", "e3"]
    assert all(s["direction"] == "forward" for s in p["steps"])


def test_agentic_subgraph_empty_without_agentic_nodes():
    g = SystemGraph.from_llm(GRAPH)
    assert not g.has_agentic() and g.agentic_subgraph()["nodes"] == []
    g2 = SystemGraph.from_llm({"nodes": GRAPH["nodes"] + [{"id": "bot", "name": "Support Bot", "type": "llm_agent"}],
                               "edges": GRAPH["edges"] + [{"id": "e6", "source": "bot", "target": "db", "type": "tool_call"}], "entry_points": ["web"]})
    sub = g2.agentic_subgraph()
    assert {n["id"] for n in sub["nodes"]} == {"bot", "db"} and [e["id"] for e in sub["edges"]] == ["e6"]


class _Scripted:
    """Returns one canned answer per role; records prompts."""

    def __init__(self, answers):
        self.answers, self.role, self.prompts = answers, None, []

    def set_role(self, role, bb):
        self.role = role

    def complete(self, prompt, **_):
        self.prompts.append((self.role, prompt))
        key = self.role.split("[")[0]
        text = self.answers.get(key, "[]")
        return Completion(text=text if isinstance(text, str) else __import__("json").dumps(text), model="scripted", stop_reason="end", stop_details=None,
                          input_tokens=1, output_tokens=1, cache_read_input_tokens=None, latency_s=0.0, request_id=None)


def _scenario(tmp_path):
    return Scenario(name="unit", diagram_py="", cdk_files={"lib/stack.ts": "x"}, threats=[], root=tmp_path)


def test_attack_path_validation_and_stride_derivation(tmp_path):
    chain = [
        {"threatName": "Valid chain", "affectedComponents": ["Public API", "Order Function", "Orders Table"],
         "attackPath": [{"step": 1, "node": "api", "action": "a"}, {"step": 2, "node": "fn", "action": "b"}, {"step": 3, "node": "Orders Table", "action": "c"}],
         "chainedThreats": ["C001"], "vulnerabilityDetails": {"howItWorks": "x"}},
        {"threatName": "Ghost chain", "attackPath": [{"step": 1, "node": "api"}, {"step": 2, "node": "mainframe"}]},
        {"threatName": "Single step", "attackPath": [{"step": 1, "node": "api"}]},
    ]
    analyst = [{"threatName": "Unauthenticated API", "affectedComponents": ["Public API"], "frameworks": {"stride": ["Spoofing"]}, "vulnerabilityDetails": {"howItWorks": "y"}}]
    prov = _Scripted({"architect": GRAPH, "analyst": analyst, "attack_path_analyst": chain, "critic": "[]", "mitigator": "[]"})
    coord = Coordinator(MultiAgentConfig(adaptive=False, use_knowledge=False, use_mitigator=False), prov)
    bb = coord.run(_scenario(tmp_path))
    chains = [c for c in bb.candidates if c.agent == "attack_path_analyst"]
    assert [c.threat["threatName"] for c in chains] == ["Valid chain"]
    assert chains[0].stride == ["spoofing"]                          # derived from chained threat C001
    assert any("unknown nodes" in n for n in bb.notes) and any("fewer than 2 steps" in n for n in bb.notes)
    assert any("candidate paths from the graph" in n for n in bb.notes)
    assert "agentic_analyst" not in [r for r, _ in prov.prompts]      # no agentic nodes: never called
    path_prompt = next(p for r, p in prov.prompts if r == "attack_path_analyst")
    assert '"target": "db"' in path_prompt and "Candidate paths from the graph" in path_prompt


def test_agentic_analyst_runs_only_with_agentic_nodes(tmp_path):
    g = dict(GRAPH); g["nodes"] = GRAPH["nodes"] + [{"id": "bot", "name": "Support Bot", "type": "llm_agent"}]
    g["edges"] = GRAPH["edges"] + [{"id": "e6", "source": "bot", "target": "db", "type": "tool_call"}]
    agentic = [{"threatName": "Prompt injection to DB write", "affectedComponents": ["Support Bot", "Orders Table"], "frameworks": {"stride": ["Tampering"]},
                "vulnerabilityDetails": {"howItWorks": "z"}, "evidence": ["e6"]}]
    prov = _Scripted({"architect": g, "analyst": "[]", "attack_path_analyst": "[]", "agentic_analyst": agentic, "critic": "[]"})
    coord = Coordinator(MultiAgentConfig(adaptive=False, use_mitigator=False), prov)
    bb = coord.run(_scenario(tmp_path))
    roles = [r for r, _ in prov.prompts]
    assert roles.count("agentic_analyst") == 1
    assert [c.threat["threatName"] for c in bb.candidates if c.agent == "agentic_analyst"] == ["Prompt injection to DB write"]
    ag_prompt = next(p for r, p in prov.prompts if r == "agentic_analyst")
    assert "Support Bot" in ag_prompt and "AGENT-" in ag_prompt          # subgraph and agent taxonomy knowledge present
