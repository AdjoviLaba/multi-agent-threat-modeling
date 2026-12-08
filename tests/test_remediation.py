import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tmexp.acse_eval import Scenario  # noqa: E402
from tmexp.agents.coordinator import Coordinator, MultiAgentConfig  # noqa: E402
from tmexp.agents.remediation import parse_adequacy, tra_summary  # noqa: E402
from tmexp.llm import Completion  # noqa: E402

GRAPH = {"nodes": [{"id": "b", "name": "Data Bucket", "type": "storage", "asset_value": "high"}, {"id": "f", "name": "Fn", "type": "compute"}],
         "edges": [{"id": "e1", "source": "f", "target": "b"}], "entry_points": ["f"],
         "existing_controls": [{"control": "S3 Block Public Access", "nodes": ["b"], "evidence": ["x"]}]}
ANALYST = [{"threatName": "Public bucket", "affectedComponents": ["Data Bucket"], "frameworks": {"stride": ["Spoofing"]}, "vulnerabilityDetails": {"howItWorks": "a"}},
           {"threatName": "Over-privileged Fn role", "affectedComponents": ["Fn"], "frameworks": {"stride": ["Elevation of Privilege"]}, "vulnerabilityDetails": {"howItWorks": "b"}}]


class _Prov:
    def __init__(self):
        self.role, self.calls = None, []
        self.adequacy_round = 0
        self.analyst_done = False

    def set_role(self, role, bb):
        self.role = role

    def complete(self, prompt, **_):
        self.calls.append((self.role, prompt))
        key = self.role.split("[")[0]
        if key == "architect":
            text = json.dumps(GRAPH)
        elif key == "analyst":
            text = "[]" if self.analyst_done else json.dumps(ANALYST)
            self.analyst_done = True
        elif key == "mitigator":
            tids = [tid for tid in ("C001", "C002") if f'"threatID": "{tid}"' in prompt]
            text = json.dumps([{"threatID": tid, "recommendations": [{"recommendationID": f"REC-{tid}-A", "description": "revised" if "Feedback from the adequacy" in prompt else "first"}]} for tid in tids])
        elif key == "adequacy_checker":
            self.adequacy_round += 1
            # first pass: C001 adequate, C002 inadequate; second pass: everything adequate
            text = json.dumps({"verdict": "inadequate" if (self.adequacy_round == 2) else "adequate", "reason": "r", "missing": "m", "concrete": True})
        else:
            text = "[]"
        return Completion(text=text, model="p", stop_reason="end", stop_details=None, input_tokens=1, output_tokens=1, cache_read_input_tokens=None, latency_s=0.0, request_id=None)


def test_mitigation_retry_targets_only_weak_threats(tmp_path):
    prov = _Prov()
    coord = Coordinator(MultiAgentConfig(adaptive=False, use_knowledge=False, use_chain_analyst=False, dedup=__import__("tmexp.agents.verification", fromlist=["DedupConfig"]).DedupConfig(method="none")), prov)
    bb = coord.run(Scenario(name="u", diagram_py="", cdk_files={"a.ts": "x"}, threats=[], root=tmp_path))
    mit_calls = [p for r, p in prov.calls if r == "mitigator"]
    assert len(mit_calls) == 2 and "Feedback from the adequacy" in mit_calls[1] and '"threatID": "C002"' in mit_calls[1] and '"threatID": "C001"' not in mit_calls[1]
    assert "S3 Block Public Access" in mit_calls[0]            # existing controls shown
    t = {x["_provenance"]["candidate"]: x for x in bb.final_threats()}
    assert t["C002"]["recommendations"][0]["description"] == "revised" and t["C001"]["recommendations"][0]["description"] == "first"
    assert all("_adequacy" in x for x in t.values())
    s = bb.verification["adequacy"]
    assert s["retried"] == 1 and s["first_pass"]["counts"].get("inadequate") == 1 and s["after_retry"]["counts"] == {"adequate": 2}
    assert sum(1 for c in bb.calls if c.agent == "adequacy_checker") == 4   # 2 first pass + 2 second pass (no cache in tests; real runs hit the cache for unchanged threats)


def test_parse_adequacy_and_tra_summary():
    assert parse_adequacy('{"verdict": "Partial", "reason": "x", "missing": "y", "concrete": false}')[0] == "partial"
    assert parse_adequacy("I would say inadequate.")[0] == "inadequate"
    assert parse_adequacy("??")[0] is None
    s = tra_summary([{"verdict": "adequate"}, {"verdict": "partial"}, {"verdict": "inadequate"}, {"verdict": None}])
    assert s["n_judged"] == 3 and abs(s["tra"] - 1 / 3) < 1e-9 and abs(s["tra_half"] - 0.5) < 1e-9 and s["errors"] == 1
