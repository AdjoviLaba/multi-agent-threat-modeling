import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tmexp.acse_eval import Scenario  # noqa: E402
from tmexp.agents.blackboard import Blackboard, parse_json_object  # noqa: E402
from tmexp.agents.coordinator import Coordinator, MultiAgentConfig  # noqa: E402
from tmexp.agents.mock import MockAgentProvider  # noqa: E402

REF = [
    {"threatID": "THREAT-001", "threatName": "Public bucket read", "affectedComponents": ["Data Bucket"],
     "frameworks": {"stride": ["Information Disclosure"]}, "cwe": "CWE-284", "vulnerabilityDetails": {"howItWorks": "anonymous read"},
     "recommendations": [{"recommendationID": "REC-001-A", "description": "block public access"}]},
    {"threatID": "THREAT-002", "threatName": "Over-privileged function role", "affectedComponents": ["Worker Lambda"],
     "frameworks": {"stride": ["Elevation of Privilege"]}, "cwe": "CWE-269", "vulnerabilityDetails": {"howItWorks": "iam:*"}},
    {"threatID": "THREAT-003", "threatName": "Unsigned events accepted", "affectedComponents": ["API Gateway"],
     "frameworks": {"stride": ["Tampering", "Spoofing"]}, "cwe": "CWE-345", "vulnerabilityDetails": {"howItWorks": "no signature check"}},
    {"threatID": "THREAT-004", "threatName": "Flooding the queue", "affectedComponents": ["Ingest Queue"],
     "frameworks": {"stride": ["Denial of Service"]}, "cwe": "CWE-400", "vulnerabilityDetails": {"howItWorks": "no throttling"}},
]


def _scenario(tmp_path):
    return Scenario(name="unit", diagram_py="", cdk_files={"lib/stack.ts": "new s3.Bucket(this, 'Data')"}, threats=REF, root=tmp_path)


def test_oracle_reproduces_reference(tmp_path):
    coord = Coordinator(MultiAgentConfig(adaptive=True), MockAgentProvider("mock-ma-oracle", REF))
    bb = coord.run(_scenario(tmp_path))
    names = sorted(t["threatName"] for t in bb.final_threats())
    assert names == sorted(t["threatName"] for t in REF)
    bucket = next(t for t in bb.final_threats() if t["threatName"] == "Public bucket read")
    assert bucket["recommendations"][0]["recommendationID"] == "REC-001-A"
    assert all(c.status == "kept" for c in bb.candidates)
    roles = [c.agent for c in bb.calls]
    assert roles[0] == "architect" and "critic" in roles and "mitigator" in roles and roles[-1] == "adequacy_checker" and sum(r.startswith("analyst") for r in roles) >= 3
    assert all(t["_provenance"]["agent"].startswith("analyst") for t in bb.final_threats())


def test_fixed_variant_runs_no_refinement_and_misses_withheld_threats(tmp_path):
    coord = Coordinator(MultiAgentConfig(adaptive=False), MockAgentProvider("mock-ma-gaps", REF))
    bb = coord.run(_scenario(tmp_path))
    assert bb.rounds_run == 0 and all(c.round == 0 for c in bb.calls)
    assert len(bb.final_threats()) < len(REF)


def test_adaptive_variant_recovers_withheld_threats(tmp_path):
    coord = Coordinator(MultiAgentConfig(adaptive=True, max_refinement_rounds=2), MockAgentProvider("mock-ma-gaps", REF))
    bb = coord.run(_scenario(tmp_path))
    assert bb.rounds_run >= 1
    assert sorted(t["threatName"] for t in bb.final_threats()) == sorted(t["threatName"] for t in REF)
    assert any(c.round > 0 for c in bb.candidates)        # provenance records the refinement round


def test_coverage_gaps_only_on_priority_components():
    from tmexp.agents.graph import SystemGraph
    bb = Blackboard(scenario="x")
    bb.graph = SystemGraph.from_llm({"nodes": [{"id": "a", "name": "Data Bucket", "type": "storage", "handles_data": ["files"]},
                                               {"id": "b", "name": "Log Group", "type": "monitoring"}],
                                     "edges": [{"id": "e1", "source": "a", "target": "b"}], "entry_points": []})
    bb.add_candidates([{"threatName": "t", "affectedComponents": ["data bucket"], "frameworks": {"stride": ["Information Disclosure"]}}], "analyst[x]", 0)
    gaps = bb.coverage_gaps(100)
    assert ("Data Bucket", "information disclosure") not in gaps
    assert ("Data Bucket", "tampering") in gaps
    assert not any(comp == "Log Group" for comp, _ in gaps)


def test_parse_json_object_variants():
    assert parse_json_object('```json\n{"a": 1}\n```')[0] == {"a": 1}
    assert parse_json_object('text {"a": [1, 2]} tail')[0] == {"a": [1, 2]}
    assert parse_json_object("[1, 2]")[0] == {}
