"""Tests for evaluate.py, synthetic_data.py and the importable baseline rules."""

import importlib

import pandas as pd

import baseline
import evaluate
import flows
from synthetic_data import DEFAULT_COUNTS, build_synthetic_flows


# --- synthetic data ----------------------------------------------------------

def test_synthetic_has_flow_columns_and_counts():
    rows = build_synthetic_flows()
    assert all(list(r.keys()) == flows.FIELDNAMES for r in rows)
    df = pd.DataFrame(rows)
    assert df["label"].value_counts().to_dict() == DEFAULT_COUNTS


def test_synthetic_is_reproducible():
    assert build_synthetic_flows(seed=5) == build_synthetic_flows(seed=5)
    assert build_synthetic_flows(seed=5) != build_synthetic_flows(seed=6)


def test_synthetic_directions_add_up():
    for r in build_synthetic_flows():
        assert r["fwd_packets"] + r["bwd_packets"] == r["packets"]
        assert r["fwd_bytes"] + r["bwd_bytes"] == r["bytes"]


# --- baseline is importable --------------------------------------------------

def test_importing_baseline_does_not_run_the_script(tmp_path, monkeypatch):
    # no data/ folder here: the old script would crash on import
    monkeypatch.chdir(tmp_path)
    importlib.reload(baseline)
    assert baseline.classify({"packets": 2, "duration": 0.001, "bytes": 120}) == "suspicious_scan"


# --- data preparation --------------------------------------------------------

def test_choose_features_rich_and_fallback():
    rich_cols = flows.FIELDNAMES
    old_cols = ["endpoints", "proto", "packets", "bytes", "duration", "syns", "label"]
    assert evaluate.choose_features(rich_cols)[0] == evaluate.RICH_FEATURES
    assert evaluate.choose_features(old_cols)[0] == evaluate.ORIGINAL_FEATURES


def test_drop_tiny_classes_and_pick_k():
    df = pd.DataFrame(build_synthetic_flows())
    kept, dropped = evaluate.drop_tiny_classes(df)
    assert dropped == {"background": 1}
    assert "background" not in set(kept["label"])

    k, note = evaluate.pick_k(kept, 5)          # smallest class (normal) has 4 rows
    assert k == 4 and "lowered" in note
    assert evaluate.pick_k(kept, 3) == (3, None)


# --- evaluation --------------------------------------------------------------

def small_eval(columns=None):
    df = pd.DataFrame(build_synthetic_flows())
    df, _ = evaluate.drop_tiny_classes(df)
    if columns:
        df = df[columns]
    features, _ = evaluate.choose_features(df.columns)
    return df, evaluate.evaluate(df, features, k=3, repeats=2, seed=0)


def test_every_model_is_scored_on_the_same_folds():
    df, res = small_eval()
    assert res["n_folds"] == 3 * 2
    for name in evaluate.MODELS:
        r = res["models"][name]
        assert len(r["accuracy"]) == len(r["macro_f1"]) == res["n_folds"]
        # each repeat tests every row once, so the summed matrix holds
        # len(df) * repeats predictions for every model
        assert r["confusion"].sum() == len(df) * 2


def test_baseline_can_never_predict_attack_blocked():
    _, res = small_eval()
    recalls = res["models"]["baseline"]["recall"]["attack_blocked"]
    assert all(r == 0 for r in recalls)


def test_evaluate_works_with_old_four_column_csv():
    cols = ["packets", "bytes", "duration", "syns", "label"]
    _, res = small_eval(columns=cols)
    assert set(res["models"]) == set(evaluate.MODELS)


def test_main_falls_back_to_synthetic(tmp_path, capsys):
    res = evaluate.main(["--data", str(tmp_path / "missing.csv"), "--k", "3", "--repeats", "1"])
    out = capsys.readouterr().out
    assert "SYNTHETIC DATA" in out
    assert "Excluded 'background'" in out
    assert res["n_folds"] == 3


def test_main_reads_real_csv_when_present(tmp_path, capsys):
    path = tmp_path / "combined_flows.csv"
    pd.DataFrame(build_synthetic_flows(seed=1)).to_csv(path, index=False)
    evaluate.main(["--data", str(path), "--k", "3", "--repeats", "1"])
    out = capsys.readouterr().out
    assert "SYNTHETIC DATA" not in out
    assert f"Data: {path}" in out
