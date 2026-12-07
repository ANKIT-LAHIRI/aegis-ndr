"""
train_and_save.py — fit the flow classifier once and save it to disk, so
the API can load it instead of retraining on every request.

How this fits with evaluate.py: evaluate.py answers "how good is this
model?" by training and testing it many times on k-fold splits. Once that
question is answered, the model you actually deploy is trained ONE more
time on ALL the rows (no test split), because more data can only help,
and the k-fold numbers are already the honest estimate of how it does on
unseen flows. This script is that final step. It prints no accuracy on
purpose: scoring a model on the rows it was trained on would look great
and mean nothing.

What gets saved (one joblib file, a plain dict):
  model           the fitted RandomForestClassifier
  features        the column names it was trained on, in order
  classes         the labels it can predict
  trained_on      the CSV path, or "synthetic" for the fake dataset
  rows            how many rows it was trained on
  sklearn_version the version that pickled it (loading a model with a
                  different scikit-learn version can break or misbehave)

Saving the feature list next to the model matters: the API must build
its input columns in exactly the same order, or the model silently reads
"bytes" as "packets".

joblib files are pickles: loading one can run arbitrary code. Only load
model files you made yourself.

Data: data/combined_flows.csv, or the SYNTHETIC dataset if that file is
missing (said clearly). A model trained on synthetic data makes the API
work end to end, but its predictions mean nothing for real traffic.

Usage:
    python train_and_save.py
    python train_and_save.py --data data/balanced_flows.csv -o models/flow_model.joblib
"""

import argparse
import os

import joblib
import sklearn
from sklearn.ensemble import RandomForestClassifier

from evaluate import DEFAULT_DATA, choose_features, load_data

DEFAULT_MODEL_PATH = os.path.join("models", "flow_model.joblib")


def train(df, features, seed=0):
    """Fit a random forest on every row of df. Same settings as the
    random_forest in evaluate.py, so the k-fold numbers describe it."""
    X = df[features].to_numpy(dtype=float)
    y = df["label"].to_numpy()
    return RandomForestClassifier(n_estimators=100, random_state=seed).fit(X, y)


def train_and_save(df, out_path=DEFAULT_MODEL_PATH, trained_on="unknown", seed=0):
    """Train on df and write the model bundle to out_path. Returns the bundle."""
    features, _ = choose_features(df.columns)
    model = train(df, features, seed)
    bundle = {
        "model": model,
        "features": features,
        "classes": [str(c) for c in model.classes_],
        "trained_on": trained_on,
        "rows": len(df),
        "sklearn_version": sklearn.__version__,
    }
    folder = os.path.dirname(out_path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    joblib.dump(bundle, out_path)
    return bundle


def load_bundle(path=DEFAULT_MODEL_PATH):
    """Load a bundle written by train_and_save(). Returns None if the file
    does not exist, so callers can fall back to the rules alone."""
    if not os.path.exists(path):
        return None
    bundle = joblib.load(path)
    if bundle.get("sklearn_version") != sklearn.__version__:
        print(f"Warning: {path} was saved with scikit-learn "
              f"{bundle.get('sklearn_version')}, running {sklearn.__version__}. "
              f"Retrain if predictions look wrong.")
    return bundle


def main(argv=None):
    parser = argparse.ArgumentParser(description="Train the flow classifier on all rows and save it.")
    parser.add_argument("--data", default=DEFAULT_DATA, help="flow CSV to train on")
    parser.add_argument("--synthetic", action="store_true",
                        help="ignore --data and use the synthetic dataset")
    parser.add_argument("-o", "--output", default=DEFAULT_MODEL_PATH,
                        help=f"where to save the model (default {DEFAULT_MODEL_PATH})")
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args(argv)

    df, synthetic = load_data(args.data, args.synthetic)
    if synthetic:
        print("*** SYNTHETIC DATA: the saved model makes the API work end to end, ***")
        print("*** but its predictions mean nothing for real traffic. Retrain on  ***")
        print("*** data/combined_flows.csv for a real model.                      ***\n")
    else:
        print(f"Data: {args.data}")

    counts = df["label"].value_counts().to_dict()
    print(f"Rows per class: {counts}")
    thin = [label for label, n in counts.items() if n < 3]
    if thin:
        print(f"Warning: {', '.join(thin)} have fewer than 3 rows; the model has "
              f"almost nothing to learn them from.")

    bundle = train_and_save(df, args.output, "synthetic" if synthetic else args.data, args.seed)
    print(f"\nTrained a random forest on {bundle['rows']} rows, "
          f"{len(bundle['features'])} features: {', '.join(bundle['features'])}")
    print(f"Saved to {args.output}")
    print("For how well it does on unseen flows, see evaluate.py (k-fold), not this script.")
    return bundle


if __name__ == "__main__":
    main()
