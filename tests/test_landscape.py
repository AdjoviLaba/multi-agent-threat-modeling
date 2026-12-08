import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tmexp.acse_eval import Scenario  # noqa: E402
from tmexp.agents.coordinator import Coordinator, MultiAgentConfig  # noqa: E402
from tmexp.agents.graph import SystemGraph  # noqa: E402
from tmexp.agents.verification import DedupConfig  # noqa: E402
from tmexp.knowledge.catalog import entries_from_update, load_landscape_update  # noqa: E402
from tmexp.knowledge.retriever import Retriever, RetrieverConfig  # noqa: E402
from tmexp.llm import Completion  # noqa: E402

GRAPH = {"nodes": [{"id": "ws", "name": "Example Workspace", "type": "compute", "aws_service": "WorkSpaces", "security_config": ["bundle: custom image"]},
                   {"id": "ad", "name": "Managed AD", "type": "identity", "aws_service": "Directory Service"},
                   {"id": "db", "name": "Orders Table", "type": "database"}],
         "edges": [{"id": "e1", "source": "ws", "target": "ad"}, {"id": "e2", "source": "ws", "target": "db"}], "entry_points": ["ws"]}
PREV = [{"threatName": "Workspace image tampering", "affectedComponents": ["Example Workspace"], "frameworks": {"stride": ["Tampering"]}, "recommendations": [{"description": "a"}]},
        {"threatName": "Table disclosure", "affectedComponents": ["Orders Table"], "frameworks": {"stride": ["Information Disclosure"]}, "recommendations": [{"description": "b"}]}]


def test_landscape_update_loads_and_matches_nodes():
    u = load_landscape_update("LU-2026-11-A")
    entries = entries_from_update(u)
    assert [e.id for e in entries] == ["AWS-WS-02"] and entries[0].source == "update"
    g = SystemGraph.from_llm(GRAPH)
    r = Retriever(cfg=RetrieverConfig(), extra_entries=entries)
    assert r.nodes_matching(g, entries) == ["ws"]
    r.attach(g)
    assert "AWS-WS-02" in g.node("ws").knowledge and "AWS-WS-02" in r.render(g)


class _Prov:
    def __init__(self):
        self.role, self.calls = None, []

    def set_role(self, role, bb):
        self.role = role

    def complete(self, prompt, **_):
        self.calls.append((self.role, prompt)); key = self.role.split("[")[0]
        if key == "analyst" and "AWS-WS-02" in prompt and "Example Workspace" in prompt:
            text = json.dumps([{"threatName": "Persistence via unverified bundle image", "affectedComponents": ["Example Workspace"], "frameworks": {"stride": ["Tampering"]},
                                "vulnerabilityDetails": {"howItWorks": "x"}, "knowledgeRefs": ["AWS-WS-02"]}])
        elif key == "mitigator":
            text = json.dumps([{"threatID": tid, "recommendations": [{"description": "verify images"}]} for tid in ("C001", "C002", "C003", "C004") if f'"threatID": "{tid}"' in prompt])
        else:
            text = "[]"
        return Completion(text=text, model="p", stop_reason="end", stop_details=None, input_tokens=1, output_tokens=1, cache_read_input_tokens=None, latency_s=0.0, request_id=None)


def test_t3_update_reanalyses_only_nodes_that_gained_knowledge(tmp_path):
    sc = Scenario(name="u", diagram_py="", cdk_files={"a.ts": "x"}, threats=[], root=tmp_path)
    prov = _Prov()
    cfg = MultiAgentConfig(adaptive=False, use_chain_analyst=False, dedup=DedupConfig(method="none"), mitigation_retry=False, adequacy_check=False)
    bb = Coordinator(cfg, prov).update_knowledge({"threats": PREV, "graph": SystemGraph.from_llm(GRAPH, version="v1").to_dict()}, sc, load_landscape_update("LU-2026-11-A"))
    assert [r for r, _ in prov.calls if r == "architect"] == []                     # graph reused, no architect call
    assert bb.update["affected_nodes"] == ["ws"] and bb.update["counts"]["carried"] == 1 and bb.update["counts"]["stale"] == 1
    final = {t["threatName"]: t for t in bb.final_threats()}
    assert "Persistence via unverified bundle image" in final and final["Persistence via unverified bundle image"]["recommendations"][0]["description"] == "verify images"
    assert final["Table disclosure"]["_provenance"]["agent"] == "carried"
    prompts = [p for r, p in prov.calls if r.startswith("analyst")]
    assert prompts and all("Example Workspace" in p and "AWS-WS-02" in p for p in prompts) and not any("- Orders Table:" in p for p in prompts)


def test_t3_update_without_matching_node_makes_no_call(tmp_path):
    sc = Scenario(name="u", diagram_py="", cdk_files={"a.ts": "x"}, threats=[], root=tmp_path)
    g = {"nodes": [{"id": "db", "name": "Orders Table", "type": "database"}], "edges": [], "entry_points": ["db"]}
    prov = _Prov()
    bb = Coordinator(MultiAgentConfig(adaptive=False, dedup=DedupConfig(method="none")), prov).update_knowledge({"threats": PREV[1:], "graph": SystemGraph.from_llm(g).to_dict()}, sc, load_landscape_update("LU-2026-11-A"))
    assert prov.calls == [] and len(bb.final_threats()) == 1 and any("nothing re-analysed" in n for n in bb.notes)
