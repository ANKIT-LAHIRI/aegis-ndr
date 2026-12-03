"""Tests for anomaly.py (Isolation Forest trained on normal flows only)."""

import argparse

import pandas as pd
import pytest

import anomaly
from evaluate import RICH_FEATURES
from synthetic_data import DEFAULT_COUNTS, build_synthetic_flows


def synthetic_df(n_normal=None, seed=0):
    counts = dict(DEFAULT_COUNTS)
    if n_normal is not None:
        counts["normal"] = n_normal
    return pd.DataFrame(build_synthetic_flows(counts, seed=seed))


def test_every_flow_gets_a_score_and_a_flag():
    df = synthetic_df()
    res = anomaly.run(df, RICH_FEATURES)
    assert len(res["scores"]) == len(res["flagged"]) == len(df)
    assert all(0 < s <= 1 for s in res["scores"])


def test_non_normal_flows_are_scored_once_per_fold():
    df = synthetic_df()
    res = anomaly.run(df, RICH_FEATURES)
    folds = res["normal_total"]
    assert folds == DEFAULT_COUNTS["normal"]
    for label, (flagged, scored) in res["per_class"].items():
        assert scored == DEFAULT_COUNTS[label] * folds
        assert 0 <= flagged <= scored
    assert "normal" not in res["per_class"]


def test_training_never_sees_attack_rows():
    """If attack rows were used for training, changing them would change
    the scores the normal rows get. They must not."""
    df = synthetic_df()
    before = anomaly.run(df, RICH_FEATURES)

    changed = df.copy()
    attack_rows = changed["label"] != "normal"
    changed.loc[attack_rows, "packets"] = 999999
    after = anomaly.run(changed, RICH_FEATURES)

    normal_rows = (df["label"] == "normal").to_numpy()
    assert (before["scores"][normal_rows] == after["scores"][normal_rows]).all()
    assert before["normal_flagged"] == after["normal_flagged"]


def test_with_enough_normal_rows_it_catches_obvious_attacks():
    # 30 synthetic normal sessions: the attacks are far from all of them
    res = anomaly.run(synthetic_df(n_normal=30), RICH_FEATURES)
    detection, false_positive_rate = anomaly.summary_rates(res)
    assert detection > 0.9
    assert false_positive_rate < 0.5


def test_too_few_normal_rows_is_refused():
    df = synthetic_df(n_normal=2)
    with pytest.raises(ValueError):
        anomaly.run(df, RICH_FEATURES)


def test_main_says_so_when_normal_rows_are_too_few(tmp_path, capsys):
    path = tmp_path / "combined_flows.csv"
    synthetic_df(n_normal=2).to_csv(path, index=False)
    assert anomaly.main(["--data", str(path)]) is None
    assert "Capture more normal sessions" in capsys.readouterr().out


def test_main_falls_back_to_synthetic_and_writes_scores(tmp_path, capsys):
    out_csv = tmp_path / "scores.csv"
    anomaly.main(["--data", str(tmp_path / "missing.csv"), "-o", str(out_csv)])
    out = capsys.readouterr().out
    assert "SYNTHETIC DATA" in out
    assert "How shaky is the threshold?" in out

    scored = pd.read_csv(out_csv)
    assert len(scored) == sum(DEFAULT_COUNTS.values())
    assert {"anomaly_score", "flagged", "label"} <= set(scored.columns)


def test_synthetic_normal_option_changes_normal_count(capsys):
    res = anomaly.main(["--synthetic", "--synthetic-normal", "6"])
    assert res["normal_total"] == 6


def test_parse_contamination():
    assert anomaly.parse_contamination("auto") == "auto"
    assert anomaly.parse_contamination("0.1") == 0.1
    with pytest.raises(argparse.ArgumentTypeError):
        anomaly.parse_contamination("0.7")
