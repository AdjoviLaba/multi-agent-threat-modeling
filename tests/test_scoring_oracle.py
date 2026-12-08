"""Self-tests that need no LLM: an oracle (the reference itself) must score 1.0, an empty answer 0.0."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from tmexp.acse_eval import load_scenario, select_pilot  # noqa: E402
from tmexp.scoring import authors_set_metrics, threat_level_metrics  # noqa: E402


def test_pilot_selection_is_deterministic():
    assert select_pilot() == select_pilot()
    assert len(select_pilot()) == 10


def test_oracle_scores_one():
    for name in select_pilot():
        sc = load_scenario(name)
        out = json.dumps(sc.threats)
        a = authors_set_metrics(out, sc.threats)
        assert a["stride_fraction_identified"] == 1.0 and a["affected_components_recall"] == 1.0
        assert a["cwe_recall"] == 1.0 and a["mitre_recall"] == 1.0 and a["owasp_recall"] == 1.0
        m = threat_level_metrics(sc.threats, sc.threats)
        assert m["precision"] == 1.0 and m["recall"] == 1.0 and m["f1"] == 1.0, (name, m["unmatched_reference"])


def test_empty_scores_zero():
    sc = load_scenario(select_pilot()[0])
    m = threat_level_metrics([], sc.threats)
    assert m["precision"] == 0.0 and m["recall"] == 0.0 and m["fn"] == len(sc.threats)


def test_shuffled_reference_still_matches():
    sc = load_scenario(select_pilot()[1])
    m = threat_level_metrics(list(reversed(sc.threats)), sc.threats)
    assert m["f1"] == 1.0
