"""STRIDE-GPT quick output must normalise into our Threat shape and be scorable."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from tmexp.baselines.stride_gpt_quick import extract_threats  # noqa: E402
from tmexp.schema import normalise_threat  # noqa: E402
from tmexp.scoring import threat_level_metrics  # noqa: E402
from tmexp.acse_eval import load_scenario, select_pilot  # noqa: E402

FAKE = {"version": "1.0", "kind": "quick", "subsystems": [{"name": "Application", "threats": [
    {"Threat Type": "Information Disclosure", "Scenario": "An attacker reads the unencrypted S3 bucket holding session recordings.",
     "Potential Impact": "Customer data exposure", "MITRE_ATTACK": ["T1530 - Data from Cloud Storage"]},
    {"Threat Type": "Elevation of Privilege", "Scenario": "Over-permissive Lambda execution role allows iam:PassRole abuse.", "Potential Impact": "Account takeover"},
]}], "cross_cutting_threats": []}


def test_normalise_stride_gpt_threat():
    ts = extract_threats(FAKE)
    assert len(ts) == 2
    n = normalise_threat(ts[0], 0)
    assert n.stride == ["information disclosure"] and n.mitre == ["T1530"] and n.components == []
    assert "s3 bucket" in n.text


def test_scorable_against_reference():
    sc = load_scenario(select_pilot()[0])
    m = threat_level_metrics(extract_threats(FAKE), sc.threats)
    assert m["n_generated"] == 2 and 0.0 <= m["precision"] <= 1.0
