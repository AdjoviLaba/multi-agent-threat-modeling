import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tmexp.judge import JudgeConfig, LLMJudge, judge_view, parse_verdict  # noqa: E402
from tmexp.llm import Completion  # noqa: E402


def test_parse_verdict_variants():
    assert parse_verdict('{"verdict": "yes", "reason": "same bucket"}')[0] == "yes"
    assert parse_verdict('```json\n{"verdict": "Partial", "reason": "r"}\n```')[0] == "partial"
    assert parse_verdict('Sure. {"verdict":"no","reason":"different component"} done')[0] == "no"
    v, reason, err = parse_verdict("I think the answer is no.")
    assert v == "no" and err is not None
    assert parse_verdict("maybe")[0] is None


def test_judge_view_hides_recommendations_and_ratings():
    v = judge_view({"threatName": "x", "recommendations": [{"description": "fix"}], "impact": {"c": "High"}, "cwe": "CWE-1"})
    assert "recommendations" not in v and "impact" not in v and v["cwe"] == "CWE-1"


class _Fake:
    def __init__(self):
        self.calls = 0

    def complete(self, prompt, **_):
        self.calls += 1
        assert "Entry A (reference)" in prompt and '"threatName": "ref"' in prompt
        return Completion(text='{"verdict": "partial", "reason": "overlap"}', model="fake", stop_reason="end", stop_details=None,
                          input_tokens=1, output_tokens=1, cache_read_input_tokens=None, latency_s=0.0, request_id=None)


def test_judge_caches_and_partial_policy(tmp_path):
    fake = _Fake()
    j = LLMJudge(JudgeConfig(), tmp_path / "cache.json", provider=fake)
    r1 = j.judge({"threatName": "ref"}, {"threatName": "gen"})
    r2 = j.judge({"threatName": "ref"}, {"threatName": "gen"})
    assert r1["verdict"] == "partial" and r1["cached"] is False and r2["cached"] is True and fake.calls == 1
    assert j.is_match("partial") is False
    assert LLMJudge(JudgeConfig(partial_counts_as_match=True), tmp_path / "c2.json", provider=fake).is_match("partial") is True


def test_make_provider_dispatch_names():
    from tmexp.llm import make_provider, OpenAICompatProvider
    import pytest
    with pytest.raises(ValueError):
        make_provider("nope", model="x")
    assert make_provider("mock-empty").mode == "mock-empty"
    assert OpenAICompatProvider.__name__ == "OpenAICompatProvider"
