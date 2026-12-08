import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tmexp.agents.blackboard import Blackboard  # noqa: E402
from tmexp.agents.graph import SystemGraph  # noqa: E402
from tmexp.agents.verification import DedupConfig, Deduplicator, risk_score, score_all  # noqa: E402


def _t(name, comps, stride, how, **extra):
    d = {"threatName": name, "affectedComponents": comps, "frameworks": {"stride": stride}, "vulnerabilityDetails": {"howItWorks": how}}
    d.update(extra); return d


def _bb():
    bb = Blackboard(scenario="x")
    bb.graph = SystemGraph.from_llm({"nodes": [{"id": "b", "name": "Data Bucket", "type": "storage", "asset_value": "high"},
                                               {"id": "l", "name": "Log Group", "type": "monitoring", "asset_value": "low"}],
                                     "edges": [{"id": "e1", "source": "b", "target": "l"}], "entry_points": ["b"]})
    cs = bb.add_candidates([
        _t("Public read access on Data Bucket", ["Data Bucket"], ["Information Disclosure"], "bucket policy allows anonymous read of all objects"),
        _t("Publicly readable Data Bucket objects", ["Data Bucket"], ["Information Disclosure"], "bucket policy allows anonymous read of all objects in the bucket", evidence=["x", "y"]),
        _t("Log Group retention disabled", ["Log Group"], ["Repudiation"], "no retention configured"),
    ], "analyst[x]", 0)
    for c in cs:
        c.status = "kept"
    return bb


def test_lexical_dedup_merges_near_duplicates_and_keeps_better():
    bb = _bb()
    info = Deduplicator(DedupConfig(method="lexical", lexical_threshold=0.6)).run(bb)
    assert info["merged"] == 1 and info["pairs_checked"] >= 1
    kept = bb.kept()
    assert [c.id for c in kept] == ["C002", "C003"]                       # C002 has more evidence, survives
    merged = bb.by_id("C001")
    assert merged.status == "merged" and merged.verdict["merge_into"] == "C002" and merged.verdict["by"] == "deduplicator"
    assert bb.final_threats()[0]["_provenance"]["merged_from"] == ["C001"]


class _FakeJudge:
    def __init__(self, verdict):
        self.verdict, self.calls = verdict, 0

    def judge(self, a, b):
        self.calls += 1
        return {"verdict": self.verdict, "reason": "fake", "cached": False}

    def is_match(self, v):
        return v == "yes"


def test_judge_dedup_only_asks_related_pairs():
    bb = _bb()
    j = _FakeJudge("no")
    info = Deduplicator(DedupConfig(method="judge"), judge=j).run(bb)
    assert j.calls == 1 and info["merged"] == 0 and len(bb.kept()) == 3     # bucket pair only; log group unrelated
    j2 = _FakeJudge("yes")
    Deduplicator(DedupConfig(method="judge"), judge=j2).run(bb)
    assert len(bb.kept()) == 2


def test_risk_scorer_uses_impact_likelihood_and_asset_value():
    g = SystemGraph.from_llm({"nodes": [{"id": "b", "name": "Data Bucket", "type": "storage", "asset_value": "high"},
                                        {"id": "l", "name": "Log Group", "type": "monitoring", "asset_value": "low"}]})
    assert risk_score({"impact": {"confidentiality": "Low"}, "likelihood": "Low", "affectedComponents": ["Data Bucket"]}, g) == (3, "medium")   # lifted by high asset
    assert risk_score({"impact": {"availability": "High"}, "likelihood": "High", "affectedComponents": ["Log Group"]}, g) == (6, "high")       # capped at 2 by low asset
    assert risk_score({"impact": {"integrity": "Critical"}, "likelihood": "High"}, None) == (9, "critical")
    bb = _bb()
    info = score_all(bb)
    assert sum(info["levels"].values()) == 3 and all("riskLevel" in c.threat for c in bb.kept())
