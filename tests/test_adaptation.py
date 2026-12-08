import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tmexp.acse_eval import Scenario  # noqa: E402
from tmexp.agents.adaptation import plan_update  # noqa: E402
from tmexp.agents.coordinator import Coordinator, MultiAgentConfig  # noqa: E402
from tmexp.agents.graph import SystemGraph  # noqa: E402
from tmexp.agents.verification import DedupConfig  # noqa: E402
from tmexp.llm import Completion  # noqa: E402

OLD = {"nodes": [{"id": "api", "name": "Public API", "type": "api"}, {"id": "fn", "name": "Order Function", "type": "compute"},
                 {"id": "db", "name": "Orders Table", "type": "database", "asset_value": "high"}, {"id": "cache", "name": "Session Cache", "type": "storage"}],
       "edges": [{"id": "e1", "source": "api", "target": "fn"}, {"id": "e2", "source": "fn", "target": "db"}, {"id": "e3", "source": "fn", "target": "cache"}], "entry_points": ["api"]}
NEW = {"nodes": [{"id": "api", "name": "Public API", "type": "api"}, {"id": "fn", "name": "Order Function", "type": "compute", "security_config": ["role: AdministratorAccess"]},
                 {"id": "db", "name": "Orders Table", "type": "database", "asset_value": "high"}, {"id": "bucket", "name": "Export Bucket", "type": "storage", "security_config": ["publicReadAccess: true"]}],
       "edges": [{"id": "e1", "source": "api", "target": "fn"}, {"id": "e2", "source": "fn", "target": "db"}, {"id": "e4", "source": "fn", "target": "bucket"}], "entry_points": ["api"]}
PREV = [
    {"threatName": "Unauthenticated API", "affectedComponents": ["Public API"], "frameworks": {"stride": ["Spoofing"]}, "recommendations": [{"description": "add authorizer"}], "_provenance": {"candidate": "C001"}},
    {"threatName": "Over-privileged function", "affectedComponents": ["Order Function"], "frameworks": {"stride": ["Elevation of Privilege"]}, "recommendations": [{"description": "least privilege"}]},
    {"threatName": "Cache poisoning", "affectedComponents": ["Session Cache"], "frameworks": {"stride": ["Tampering"]}, "recommendations": [{"description": "x"}]},
    {"threatName": "Table data disclosure", "affectedComponents": ["Orders Table"], "frameworks": {"stride": ["Information Disclosure"]}, "recommendations": [{"description": "y"}]},
]


def test_plan_update_classifies_carried_stale_retired():
    old, new = SystemGraph.from_llm(OLD, version="v1"), SystemGraph.from_llm(NEW, version="v2")
    plan = plan_update(old, new, PREV)
    names = lambda L: [t["threatName"] for t in L]  # noqa: E731
    assert names(plan.retired) == ["Cache poisoning"]
    assert names(plan.stale) == ["Over-privileged function"]
    assert set(names(plan.carried)) == {"Unauthenticated API", "Table data disclosure"}
    assert set(plan.affected_nodes) == {"fn", "bucket"} and plan.removed_nodes == ["cache"]
    assert ("Export Bucket", "information disclosure") in plan.focus_cells and not any(n == "Public API" for n, _ in plan.focus_cells)
    assert plan_update(old, old, PREV).is_empty()


class _Prov:
    def __init__(self, graph):
        self.graph, self.role, self.calls = graph, None, []

    def set_role(self, role, bb):
        self.role = role

    def complete(self, prompt, **_):
        self.calls.append((self.role, prompt)); key = self.role.split("[")[0]
        if key == "architect":
            text = json.dumps(self.graph)
        elif key == "analyst" and "Export Bucket" in prompt and "information disclosure" in self.role:
            text = json.dumps([{"threatName": "Public export bucket", "affectedComponents": ["Export Bucket"], "frameworks": {"stride": ["Information Disclosure"]}, "vulnerabilityDetails": {"howItWorks": "public read"}}])
        elif key == "mitigator":
            text = json.dumps([{"threatID": tid, "recommendations": [{"description": "block public access"}]} for tid in ("C001", "C002", "C003", "C004", "C005") if f'"threatID": "{tid}"' in prompt])
        elif key == "adequacy_checker":
            text = json.dumps({"verdict": "adequate", "reason": "ok", "missing": None, "concrete": True})
        else:
            text = "[]"
        return Completion(text=text, model="p", stop_reason="end", stop_details=None, input_tokens=1, output_tokens=1, cache_read_input_tokens=None, latency_s=0.0, request_id=None)


def _cfg():
    return MultiAgentConfig(adaptive=False, use_knowledge=False, use_chain_analyst=False, dedup=DedupConfig(method="none"), mitigation_retry=False)


def test_update_retires_carries_and_analyses_only_affected_nodes(tmp_path):
    sc = Scenario(name="v2", diagram_py="", cdk_files={"a.ts": "x"}, threats=[], root=tmp_path)
    prov = _Prov(NEW)
    bb = Coordinator(_cfg(), prov).update({"threats": PREV, "graph": SystemGraph.from_llm(OLD, version="v1").to_dict()}, sc)
    final = {t["threatName"]: t for t in bb.final_threats()}
    assert "Cache poisoning" not in final                                   # retired
    assert final["Unauthenticated API"]["recommendations"][0]["description"] == "add authorizer"   # carried with its mitigations
    assert final["Unauthenticated API"]["_provenance"]["agent"] == "carried" and final["Unauthenticated API"]["_carried_from"]["candidate"] == "C001"
    assert "Public export bucket" in final and final["Public export bucket"]["recommendations"][0]["description"] == "block public access"
    assert "Over-privileged function" in final                              # stale, re-verified (critic returned [] -> kept)
    analyst_prompts = [p for r, p in prov.calls if r.startswith("analyst")]
    assert analyst_prompts and all("Focus list for this pass" in p and "Export Bucket" in p for p in analyst_prompts)
    assert not any("- Public API:" in p for p in analyst_prompts)           # untouched node not in any focus list
    assert bb.update["counts"]["retired"] == 1 and bb.update["counts"]["carried"] == 2 and bb.update["counts"]["stale"] == 1
    assert bb.graph.parent_version == "v1"


def test_update_without_change_makes_no_analysis_call(tmp_path):
    sc = Scenario(name="v1b", diagram_py="", cdk_files={"a.ts": "x"}, threats=[], root=tmp_path)
    prov = _Prov(OLD)
    bb = Coordinator(_cfg(), prov).update({"threats": PREV, "graph": SystemGraph.from_llm(OLD, version="v1").to_dict()}, sc)
    assert [r for r, _ in prov.calls] == ["architect"]
    assert len(bb.final_threats()) == len(PREV) and any("no architecture change" in n for n in bb.notes)


def test_text_diff_marks_only_nodes_named_in_changed_lines():
    from tmexp.agents.adaptation import changed_lines, nodes_touched_by_text
    old_t = "const vdiWorkloadSg = new ec2.SecurityGroup(this, 'VdiWorkloadSg', {});\nconst adConnector = new ds.CfnMicrosoftAD(this, 'ManagedAd', {});\n"
    new_t = old_t + "vdiWorkloadSg.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(3389), 'RDP from anywhere');\n"
    lines = changed_lines(old_t, new_t)
    assert lines == ["vdiWorkloadSg.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(3389), 'RDP from anywhere');"]
    g = SystemGraph.from_llm({"nodes": [{"id": "vdi-workload-sg", "name": "VDI Workload SG", "type": "network", "evidence": ["cdk.ts: new ec2.SecurityGroup(this, 'VdiWorkloadSg')"]},
                                        {"id": "managed-ad", "name": "Managed AD", "type": "identity", "evidence": ["cdk.ts: CfnMicrosoftAD 'ManagedAd'"]}]})
    assert nodes_touched_by_text(g, lines) == ["vdi-workload-sg"]
    # plan with texts: unchanged wording of the Architect does not make nodes "modified"
    old_g = SystemGraph.from_llm(OLD, version="v1")
    reworded = json.loads(json.dumps(OLD)); reworded["nodes"][1]["security_config"] = ["role has AdministratorAccess (reworded)"]
    plan = plan_update(old_g, SystemGraph.from_llm(reworded, version="v2"), PREV, old_text="a\nb\n", new_text="a\nb\n")
    assert plan.is_empty() and len(plan.carried) == len(PREV)
