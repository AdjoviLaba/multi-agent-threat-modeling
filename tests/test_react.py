import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tmexp.acse_eval import Scenario  # noqa: E402
from tmexp.baselines.react_agent import ReActConfig, Tools, parse_step, run_react  # noqa: E402
from tmexp.knowledge.catalog import Catalog  # noqa: E402
from tmexp.llm import Completion  # noqa: E402

CDK = "import * as s3 from 'aws-cdk-lib/aws-s3';\nconst b = new s3.Bucket(this, 'Data', { publicReadAccess: true });\nconst sg = new ec2.SecurityGroup(this, 'Sg', {});\nsg.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(22));\n"


def _sc(tmp_path):
    return Scenario(name="u", diagram_py="# diagram", cdk_files={"lib/stack.ts": CDK}, threats=[], root=tmp_path)


def test_parse_step_variants():
    a, i, e = parse_step('Thought: x\nAction: read_file\nAction Input: {"path": "lib/stack.ts", "start": 1, "end": 10}')
    assert (a, i["path"], e) == ("read_file", "lib/stack.ts", None)
    a, i, e = parse_step('Thought: x\nAction: finish\nAction Input: {"threats": [{"threatName": "t"}]} trailing prose')
    assert a == "finish" and i["threats"][0]["threatName"] == "t"
    assert parse_step("just text")[0] is None
    a, i, e = parse_step("Action: search_code\nAction Input: {\"pattern\": \"anyIpv4\"")   # unbalanced -> repair or error, never a crash
    assert a == "search_code"


def test_tools_read_search_lookup(tmp_path):
    t = Tools(_sc(tmp_path), Catalog(), top_k=3)
    assert "lib/stack.ts" in t.list_files({}) and "diagram.py" in t.list_files({})
    out = t.read_file({"path": "stack.ts", "start": 2, "end": 3})
    assert "publicReadAccess" in out and "lines 2-3 of 4" in out
    assert "error" in t.read_file({"path": "nope.ts"})
    assert "lib/stack.ts:4" in t.search_code({"pattern": "anyipv4"}) and t.search_code({"pattern": "zzz"}) == "no match"
    k = t.lookup_knowledge({"query": "s3 bucket public read access"})
    assert "AWS-S3-01" in k and k.count("\n") <= 2


class _Scripted:
    def __init__(self, texts):
        self.texts, self.i = texts, 0

    def complete(self, prompt, **_):
        text = self.texts[min(self.i, len(self.texts) - 1)]; self.i += 1
        return Completion(text=text, model="s", stop_reason="end", stop_details=None, input_tokens=10, output_tokens=5, cache_read_input_tokens=None, latency_s=0.0, request_id=None)


def test_run_react_loop_and_finish(tmp_path):
    prov = _Scripted(['Thought: a\nAction: list_files\nAction Input: {}',
                      'Thought: b\nAction: search_code\nAction Input: {"pattern": "publicReadAccess"}\nObservation: (hallucinated, must be cut)',
                      'Thought: c\nAction: bogus\nAction Input: {}',
                      'Thought: d\nAction: finish\nAction Input: {"threats": [{"threatName": "Public bucket", "affectedComponents": ["Data"], "frameworks": {"stride": ["Information Disclosure"]}}]}'])
    res = run_react(_sc(tmp_path), prov, ReActConfig(max_steps=10), catalog=None)
    assert res.finished and res.stop_reason == "finish" and [t["threatName"] for t in res.threats] == ["Public bucket"]
    assert [s["action"] for s in res.steps] == ["list_files", "search_code", "bogus", "finish"]
    assert res.input_tokens == 40 and res.output_tokens == 20


def test_run_react_step_cap_forces_finish(tmp_path):
    prov = _Scripted(['Thought: loop\nAction: list_files\nAction Input: {}'] * 3 + ['Action: finish\nAction Input: {"threats": [{"threatName": "late"}]}'])
    res = run_react(_sc(tmp_path), prov, ReActConfig(max_steps=3), catalog=None)
    assert not res.finished or res.stop_reason.startswith("max steps")
    assert res.stop_reason.startswith("max steps") and res.threats[0]["threatName"] == "late" and len(res.steps) == 4
