"""
evaluate.py — compare the rule baseline, a decision tree and a random
forest on the SAME repeated stratified k-fold splits.

Why this replaces the single 70/30 split in train.py: with ~36 rows, one
split put 10 rows in the test set, and accuracy swung from 72.7% to 90.9%
depending only on the seed (see README). With k-fold, EVERY row is tested
exactly once per repeat, and repeating with different shuffles gives a
mean and a spread instead of one lucky (or unlucky) number.

What gets reported, per model:
  - accuracy and macro-F1, as mean +/- std over all folds
    (macro-F1 averages the per-class F1 scores, so a rare class counts as
    much as portscan; plain accuracy is dominated by the biggest class)
  - "binary" accuracy: attack-like vs benign, the question baseline.py
    was written to answer
  - recall for each class, mean +/- std over folds
  - one confusion matrix summed over every fold of every repeat

The rules in baseline.py only ever answer scan / bruteforce / normal, so
for the multi-class scores they are mapped to portscan / attack / normal.
They can never output attack_blocked or background, and the report shows
that honestly as 0 recall. The rules learn nothing from the training
folds; they are scored on each test fold so their spread is comparable.

Small classes: stratified k-fold needs every class to have at least k
rows (one per test fold). Classes with fewer than 2 rows are excluded,
because a single row can never be in a training fold and a test fold at
the same time. If the smallest remaining class has fewer than k rows,
k is lowered to that size. Both are printed, never done silently.

Data: data/combined_flows.csv by default. If it does not exist (the real
captures are not in this repo), a SYNTHETIC dataset from
synthetic_data.py is used and the output says so on every run.

Usage:
    python evaluate.py
    python evaluate.py --data data/balanced_flows.csv --k 5 --repeats 10
    python evaluate.py --synthetic
"""

import argparse
import os

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, recall_score
from sklearn.model_selection import RepeatedStratifiedKFold
from sklearn.tree import DecisionTreeClassifier

import baseline
from synthetic_data import build_synthetic_flows

DEFAULT_DATA = os.path.join("data", "combined_flows.csv")

ORIGINAL_FEATURES = ["packets", "bytes", "duration", "syns"]
RICH_FEATURES = ORIGINAL_FEATURES + [
    "dst_port", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes",
    "pkt_size_mean", "pkt_size_std", "iat_mean", "iat_std", "fins", "rsts",
]

# baseline.classify() output -> the dataset label it stands for
RULE_TO_LABEL = {
    "suspicious_scan": "portscan",
    "suspicious_bruteforce": "attack",
    "normal": "normal",
}

MODELS = ["baseline", "decision_tree", "random_forest"]


# --- data preparation --------------------------------------------------------

def load_data(path=DEFAULT_DATA, force_synthetic=False):
    """Return (DataFrame, is_synthetic)."""
    if not force_synthetic and os.path.exists(path):
        return pd.read_csv(path), False
    return pd.DataFrame(build_synthetic_flows()), True


def choose_features(columns):
    """Use the richer flows.py columns if the CSV has them all, otherwise
    fall back to the original four (CSV made by an older flows.py)."""
    if all(c in columns for c in RICH_FEATURES):
        return RICH_FEATURES, "all flow features"
    return ORIGINAL_FEATURES, ("original 4 features only (this CSV predates the richer "
                               "columns; re-run flows.py on the pcaps to get them)")


def drop_tiny_classes(df, min_rows=2):
    """Remove classes with fewer than min_rows rows. Returns (df, {label: n})."""
    counts = df["label"].value_counts()
    tiny = {label: int(n) for label, n in counts.items() if n < min_rows}
    return df[~df["label"].isin(tiny)].reset_index(drop=True), tiny


def pick_k(df, wanted_k):
    """k cannot exceed the size of the smallest class. Returns (k, note)."""
    smallest = int(df["label"].value_counts().min())
    if smallest >= wanted_k:
        return wanted_k, None
    return smallest, (f"k lowered from {wanted_k} to {smallest}: the smallest class has "
                      f"only {smallest} rows, and stratified k-fold needs one per test fold")


# --- the three detectors -----------------------------------------------------

def baseline_predict(df):
    """Run the hand-written rules on every row, mapped to dataset labels."""
    return np.array([RULE_TO_LABEL[baseline.classify(row)]
                     for row in df.to_dict("records")])


def make_model(name, seed):
    if name == "decision_tree":
        return DecisionTreeClassifier(max_depth=3, random_state=seed)   # same as train.py
    if name == "random_forest":
        return RandomForestClassifier(n_estimators=100, random_state=seed)
    raise ValueError(name)


def to_binary(labels):
    return np.isin(labels, baseline.ATTACK_LIKE)


# --- evaluation --------------------------------------------------------------

def evaluate(df, features, k=5, repeats=10, seed=0):
    """Score every model on the same folds. Returns a dict with the class
    list, number of folds, and per-model fold scores and confusion matrix."""
    X = df[features].to_numpy(dtype=float)
    y = df["label"].to_numpy()
    classes = sorted(set(y))
    rule_preds = baseline_predict(df)   # rules don't train, so predict once

    results = {name: {"accuracy": [], "macro_f1": [], "binary_accuracy": [],
                      "recall": {c: [] for c in classes},
                      "confusion": np.zeros((len(classes), len(classes)), dtype=int)}
               for name in MODELS}

    splitter = RepeatedStratifiedKFold(n_splits=k, n_repeats=repeats, random_state=seed)
    n_folds = 0
    for train_idx, test_idx in splitter.split(X, y):
        n_folds += 1
        y_test = y[test_idx]
        for name in MODELS:
            if name == "baseline":
                pred = rule_preds[test_idx]
            else:
                model = make_model(name, seed).fit(X[train_idx], y[train_idx])
                pred = model.predict(X[test_idx])

            r = results[name]
            r["accuracy"].append(accuracy_score(y_test, pred))
            r["macro_f1"].append(f1_score(y_test, pred, labels=classes,
                                          average="macro", zero_division=0))
            r["binary_accuracy"].append(accuracy_score(to_binary(y_test), to_binary(pred)))
            per_class = recall_score(y_test, pred, labels=classes,
                                     average=None, zero_division=0)
            for c, value in zip(classes, per_class):
                r["recall"][c].append(value)
            r["confusion"] += confusion_matrix(y_test, pred, labels=classes)

    return {"classes": classes, "n_folds": n_folds, "models": results}


# --- report ------------------------------------------------------------------

def pm(values):
    """'mean +/- std' as percentages."""
    return f"{np.mean(values):6.1%} +/- {np.std(values):5.1%}"


def print_report(res):
    classes, models = res["classes"], res["models"]

    print(f"\n=== Overall ({res['n_folds']} folds) ===\n")
    print(f"{'MODEL':<16}{'ACCURACY':>18}{'MACRO-F1':>18}{'BINARY ACC':>18}")
    print("-" * 70)
    for name in MODELS:
        r = models[name]
        print(f"{name:<16}{pm(r['accuracy']):>18}{pm(r['macro_f1']):>18}"
              f"{pm(r['binary_accuracy']):>18}")

    print("\n=== Recall per class (mean +/- std over folds) ===\n")
    print(f"{'CLASS':<16}" + "".join(f"{name:>18}" for name in MODELS))
    print("-" * (16 + 18 * len(MODELS)))
    for c in classes:
        print(f"{c:<16}" + "".join(f"{pm(models[name]['recall'][c]):>18}" for name in MODELS))

    print("\n=== Confusion matrices, summed over all folds "
          "(rows = true label, columns = predicted) ===")
    width = max(len(c) for c in classes) + 2
    for name in MODELS:
        print(f"\n{name}")
        print(" " * width + "".join(f"{c[:10]:>11}" for c in classes))
        for c, row in zip(classes, models[name]["confusion"]):
            print(f"{c:<{width}}" + "".join(f"{v:>11}" for v in row))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Repeated stratified k-fold comparison.")
    parser.add_argument("--data", default=DEFAULT_DATA, help="flow CSV to evaluate on")
    parser.add_argument("--synthetic", action="store_true",
                        help="ignore --data and use the synthetic dataset")
    parser.add_argument("--k", type=int, default=5, help="number of folds (default 5)")
    parser.add_argument("--repeats", type=int, default=10,
                        help="how many times to reshuffle and redo k-fold (default 10)")
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args(argv)

    df, synthetic = load_data(args.data, args.synthetic)
    if synthetic:
        print("*** SYNTHETIC DATA: these are fake flows shaped like the README table. ***")
        print("*** The numbers below test the code, not Aegis. Real results need the   ***")
        print("*** real captures in data/combined_flows.csv.                           ***\n")
    else:
        print(f"Data: {args.data}")

    features, note = choose_features(df.columns)
    print(f"Features: {note} -> {', '.join(features)}")
    print(f"Rows per class: {df['label'].value_counts().to_dict()}")

    df, dropped = drop_tiny_classes(df)
    for label, n in dropped.items():
        print(f"Excluded '{label}' ({n} row): a class needs at least 2 rows to be in a "
              f"training fold and a test fold at the same time. Capture more of it.")
    if df["label"].nunique() < 2:
        print("Fewer than 2 classes left, nothing to compare.")
        return None

    k, k_note = pick_k(df, args.k)
    if k_note:
        print(k_note)

    floor = df["label"].value_counts().max() / len(df)
    print(f"\n{k}-fold x {args.repeats} repeats on {len(df)} rows. "
          f"Always guessing the biggest class would already score {floor:.1%} accuracy.")

    res = evaluate(df, features, k=k, repeats=args.repeats, seed=args.seed)
    print_report(res)
    return res


if __name__ == "__main__":
    main()
