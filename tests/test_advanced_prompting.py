import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tmexp.baselines.advanced_prompting import SelfConsistencyConfig, merge_samples  # noqa: E402


def _t(tid, name, stride, how):
    return {"threatID": tid, "threatName": name, "frameworks": {"stride": stride},
            "vulnerabilityDetails": {"howItWorks": how}}


def test_merge_keeps_threats_seen_in_two_samples_and_drops_singletons():
    a = _t("T1", "Public S3 bucket exposes data", ["Information Disclosure"], "bucket policy allows anonymous read")
    a2 = _t("T9", "Publicly readable S3 bucket exposes data", ["Information Disclosure"], "bucket policy allows anonymous read access")
    b = _t("T2", "Lambda role over-privileged", ["Elevation of Privilege"], "role has iam:* on all resources")
    lonely = _t("T3", "Missing WAF on API Gateway", ["Denial of Service"], "no rate limiting")
    merged, stats = merge_samples([[a, b], [a2, lonely], [b]], SelfConsistencyConfig(n_samples=3, min_votes=2))
    names = sorted(t["threatName"] for t in merged)
    assert names == ["Lambda role over-privileged", "Public S3 bucket exposes data"]
    assert stats["n_clusters"] == 3 and stats["n_kept"] == 2
    assert merged[0]["_self_consistency"]["votes"] == 2


def test_merge_does_not_cluster_across_disjoint_stride():
    a = _t("T1", "Unauthorized access to database", ["Information Disclosure"], "x")
    b = _t("T2", "Unauthorized access to database", ["Denial of Service"], "x")
    merged, stats = merge_samples([[a], [b]], SelfConsistencyConfig(n_samples=2, min_votes=2))
    assert merged == [] and stats["n_clusters"] == 2


def test_fewshot_exemplar_never_comes_from_evaluated_scenarios(tmp_path, monkeypatch):
    from tmexp.baselines import advanced_prompting as ap
    monkeypatch.setattr(ap, "list_scenarios", lambda: ["a", "b", "c", "d"])
    assert ap.choose_exemplar_scenario(["a", "b", "c"]) == "d"
    import pytest
    with pytest.raises(ValueError):
        ap.choose_exemplar_scenario(["a", "b", "c", "d"])


def test_budget_matched_samples_reads_multi_agent_metrics(tmp_path):
    import json
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments" / "pilot-acse-eval"))
    from run_advanced_prompting import budget_matched_samples
    (tmp_path / "metrics.json").write_text(json.dumps({"calls_total": 29, "n_scenarios": 2}))
    n, note = budget_matched_samples(tmp_path)
    assert n == 14 and note["calls_per_scenario"] == 14.5
