import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tmexp.agents.graph import SystemGraph, diff  # noqa: E402

RAW = {
    "nodes": [
        {"id": "api", "name": "Public API Gateway", "type": "api", "asset_value": "medium", "evidence": ["lib/stack.ts: new apigw.RestApi"]},
        {"id": "fn", "name": "Order Function", "type": "Lambda", "handles_data": ["orders"], "security_config": ["role has dynamodb:*"]},
        {"id": "db", "name": "Orders Table", "type": "database", "handles_data": ["PII"], "asset_value": "high"},
        {"id": "agent", "name": "Support Agent", "type": "llm_agent"},
        {"name": "Weird Thing", "type": "blob"},
    ],
    "edges": [
        {"id": "e1", "source": "api", "target": "fn", "type": "invokes", "authenticated": "false"},
        {"id": "e2", "from": "Order Function", "to": "Orders Table", "type": "reads", "encrypted_in_transit": True},
        {"id": "e3", "source": "fn", "target": "ghost", "type": "data_flow"},
    ],
    "trust_boundaries": [{"name": "internet", "nodes": ["api"], "exposure": "internet"}, {"name": "vpc", "nodes": ["fn", "db"], "exposure": "vpc"}],
    "entry_points": ["api", "nope"],
    "existing_controls": [{"control": "WAF", "nodes": ["api"], "evidence": ["x"]}],
    "assumptions": ["none"],
}


def test_from_llm_normalises_aliases_and_reports_issues():
    g = SystemGraph.from_llm(RAW, version="v1")
    ids = {n.id: n for n in g.nodes}
    assert ids["fn"].type == "compute"                       # alias "Lambda"
    assert ids["weird-thing"].type == "other"                 # unknown type, reported
    assert any("unknown type" in i for i in g.issues)
    assert len(g.edges) == 2                                  # dangling edge skipped
    assert any("dangling" in i for i in g.issues)
    e2 = next(e for e in g.edges if e.id == "e2")
    assert (e2.source, e2.target, e2.type) == ("fn", "db", "data_flow")   # names resolved, alias "reads"
    assert next(e for e in g.edges if e.id == "e1").authenticated is False
    assert g.entry_points == ["api"] and any("entry point" in i for i in g.issues)
    assert g.has_agentic() and g.version == "v1"


def test_priority_nodes_and_queries():
    g = SystemGraph.from_llm(RAW)
    pr = {n.id for n in g.priority_nodes()}
    assert {"api", "fn", "db"} <= pr and "weird-thing" not in pr
    assert g.match_node("orders table") == "db" and g.match_node("AWS Lambda Order Function") == "fn"
    assert g.boundary_of("api") == "internet" and len(g.boundary_crossing_edges()) >= 1


def test_round_trip():
    g = SystemGraph.from_llm(RAW, version="v1")
    g2 = SystemGraph.from_dict(g.to_dict())
    assert g2.to_dict() == g.to_dict()


def test_diff_detects_added_removed_modified():
    old = SystemGraph.from_llm(RAW)
    import copy
    raw2 = copy.deepcopy(RAW)
    raw2["nodes"] = [n for n in raw2["nodes"] if n.get("id") != "agent"]                # removed node
    raw2["nodes"][1]["security_config"] = ["least-privilege role"]                     # modified node
    raw2["nodes"].append({"id": "cache", "name": "Session Cache", "type": "storage"})  # added node
    raw2["edges"].append({"id": "e4", "source": "fn", "target": "cache", "type": "data_flow"})
    raw2["edges"] = [e for e in raw2["edges"] if e["id"] != "e1"]                     # removed edge
    new = SystemGraph.from_llm(raw2)
    d = diff(old, new)
    assert d.added_nodes == ["cache"] and d.removed_nodes == ["agent"] and d.modified_nodes == ["fn"]
    assert d.added_edges == ["e4"] and d.removed_edges == ["e1"]
    assert set(d.affected_nodes) == {"cache", "fn"}
    assert not d.is_empty() and diff(old, old).is_empty()
