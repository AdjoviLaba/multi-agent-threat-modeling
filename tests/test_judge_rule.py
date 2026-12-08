import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tmexp.scoring import JudgeMatchConfig, threat_level_metrics_judge  # noqa: E402


def _t(name, stride):
    return {"threatName": name, "frameworks": {"stride": [stride]}, "description": name}


def test_partial_is_neither_tp_nor_fp():
    gen = [_t("g0 yes", "Spoofing"), _t("g1 partial", "Tampering"), _t("g2 no", "Repudiation"), _t("g3 yes again", "Spoofing")]
    ref = [_t("r0", "Spoofing"), _t("r1", "Tampering"), _t("r2", "Denial of Service")]
    verdicts = {(0, 0): "yes", (1, 1): "partial", (2, 2): "no", (3, 0): "yes", (2, 0): None}
    m = threat_level_metrics_judge(gen, ref, verdicts, JudgeMatchConfig())
    assert m["generated"] == {"tp": 2, "fp": 1, "partial": 1, "partial_share": 0.25}
    assert m["precision"] == 2 / 3                      # partial excluded from numerator and denominator
    assert m["reference"] == {"covered": 1, "partially_covered": 1, "missed": 1}
    assert m["recall"] == 1 / 3 and m["recall_excluding_partial"] == 0.5
    assert m["false_positives"] == 1
    assert m["one_to_one"]["tp"] == 1                   # two generated threats match r0 but only one pair in the 1:1 view
    assert m["completeness_per_stride"] == {"spoofing": 1.0, "tampering": 0.0, "denial of service": 0.0}
    assert m["sensitivity_partial_half"]["precision"] == (2 + 0.5) / 4
    assert m["missed_reference"] == ["r2"] or len(m["missed_reference"]) == 1


def test_missing_pairs_count_as_no_and_empty_sides():
    m = threat_level_metrics_judge([_t("g", "Spoofing")], [_t("r", "Spoofing")], {}, JudgeMatchConfig())
    assert m["precision"] == 0.0 and m["recall"] == 0.0 and m["false_positives"] == 1
    e = threat_level_metrics_judge([], [_t("r", "Spoofing")], {}, JudgeMatchConfig())
    assert e["precision"] == 0.0 and e["recall"] == 0.0 and e["n_generated"] == 0
