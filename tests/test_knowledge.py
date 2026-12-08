import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tmexp.agents.graph import SystemGraph  # noqa: E402
from tmexp.knowledge.catalog import Catalog  # noqa: E402
from tmexp.knowledge.retriever import Retriever, RetrieverConfig  # noqa: E402

GRAPH = {"nodes": [
    {"id": "bucket", "name": "Uploads Bucket", "type": "storage", "aws_service": "S3", "security_config": ["blockPublicAccess: not set", "encryption: S3_MANAGED"]},
    {"id": "fn", "name": "Resize Function", "type": "compute", "aws_service": "Lambda", "security_config": ["role: AdministratorAccess", "environment: API_KEY=..."]},
    {"id": "bot", "name": "Support Agent", "type": "llm_agent"},
    {"id": "logs", "name": "App Logs", "type": "monitoring", "aws_service": "CloudWatch"},
], "edges": [{"id": "e1", "source": "fn", "target": "bucket", "type": "data_flow"}], "entry_points": ["fn"]}


def test_catalog_loads_all_sources_with_manifest():
    c = Catalog()
    counts = {s: len(c.by_source(s)) for s in ("aws", "agent", "cwe", "capec", "attack")}
    assert counts["aws"] >= 30 and counts["agent"] >= 6
    assert counts["cwe"] > 900 and counts["capec"] > 500 and counts["attack"] > 600
    assert c.get("CWE-284") is not None and c.get("T1530") is not None and c.get("CAPEC-1") is not None
    assert set(c.versions()) >= {"cwe", "capec", "attack"}
    # every curated reference resolves to a real catalog entry
    missing = [(e.id, r) for e in c.by_source("aws") + c.by_source("agent") for r in e.cwe + e.attack if c.get(r) is None]
    assert missing == [], missing


def test_retriever_attaches_relevant_entries():
    g = SystemGraph.from_llm(GRAPH)
    r = Retriever(cfg=RetrieverConfig())
    info = r.attach(g)
    k = {n.id: n.knowledge for n in g.nodes}
    assert any(x.startswith("AWS-S3") for x in k["bucket"]) and not any(x.startswith("AWS-RDS") for x in k["bucket"])
    assert any(x.startswith("AWS-IAM") or x.startswith("AWS-LAMBDA") for x in k["fn"])
    assert any(x.startswith("AGENT-") for x in k["bot"])                  # agentic node always gets the taxonomy
    assert any(x.startswith("CWE-") for x in k["bucket"]) and any(x.startswith("T1") for x in k["bucket"])   # transitive refs
    assert info["nodes_with_knowledge"] >= 3 and info["entries_attached"] == sum(len(v) for v in k.values())


def test_render_is_bounded_and_deterministic():
    g = SystemGraph.from_llm(GRAPH)
    r = Retriever(cfg=RetrieverConfig(max_render_chars=600))
    r.attach(g)
    t1, t2 = r.render(g), r.render(g)
    assert t1 == t2 and len(t1) <= 650 and "truncated" in t1
    r2 = Retriever(cfg=RetrieverConfig()); r2.attach(g)
    assert "Uploads Bucket" in r2.render(g) and "AWS-S3-01" in r2.render(g)
