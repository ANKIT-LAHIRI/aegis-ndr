"""
anomaly.py — an unsupervised detector: an Isolation Forest that only
ever sees NORMAL traffic.

Why this exists next to evaluate.py: the decision tree and random forest
can only recognise attacks they were shown during training. A new kind of
attack (a different scan, a new brute-force tool, data exfiltration)
would just be forced into whichever known class looks closest. An
anomaly detector asks a different question: "does this flow look like
the normal traffic I learned?" Anything that doesn't is flagged, even if
no attack like it was ever labelled. In this script the attack labels
are used ONLY to score the detector afterwards, never to train it.

How an Isolation Forest works, in short: it builds many random trees,
each splitting the data on a random feature at a random value. A point
that is far from the rest gets cut off ("isolated") after only a few
splits; a point inside the normal cluster needs many. Short average path
length -> high anomaly score. sklearn's score_samples() returns the
NEGATIVE of that score, so this script flips the sign: higher = more
anomalous, in (0, 1]. With contamination="auto" a flow is flagged when
its score is above 0.5 (the threshold from the original paper).

Evaluation, honestly:
  - Leave-one-out over the normal rows: for each normal flow, train on
    all the OTHER normal flows, then score the held-out one. If it gets
    flagged, that is a false positive. This tests the detector on normal
    traffic it has never seen, which is the only fair way to count false
    alarms (a model always likes the rows it was trained on).
  - In the same fold, every non-normal flow is scored too, so each fold
    gives one detection result per attack flow. Results are summed over
    all folds. (No flow is ever scored by a detector that trained on it.)
  - background is benign but is NOT in the training set (it is a
    different kind of benign traffic). If it gets flagged, that is
    reported as a false positive on benign traffic, not as a detection.

The big weakness: there are very few normal sessions. The detector's
idea of "normal" is a handful of long SSH sessions, so a perfectly
legitimate but different flow (a short SSH login, a web request) would
also look anomalous. The contamination setting, which decides where the
flag threshold sits, is shaky for the same reason: it is meant to be
"the fraction of training data that is anomalous", which cannot be
estimated from a few rows. The script prints a small table showing how
the results move when that setting changes, instead of hiding it.

Isolation Forest also cannot extrapolate: a flow 1000x bigger than any
normal flow gets roughly the same score as one just past the edge,
because both are cut off by the same outermost split. And a feature that
never varies in the normal rows (e.g. syns is always 1) is never used
for a split, so a flow that differs only in that feature looks normal.

Data: data/combined_flows.csv, or the SYNTHETIC dataset from
synthetic_data.py if that file is missing (said clearly on every run).
On synthetic data, --synthetic-normal N generates N normal rows instead
of 4, to show how much the detector depends on having enough normal
traffic.

Usage:
    python anomaly.py
    python anomaly.py --data data/balanced_flows.csv
    python anomaly.py --contamination 0.1 -o data/anomaly_scores.csv
    python anomaly.py --synthetic --synthetic-normal 30
"""

import argparse
import os

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

import baseline
from evaluate import DEFAULT_DATA, choose_features, load_data
from synthetic_data import DEFAULT_COUNTS, build_synthetic_flows

NORMAL = "normal"
# Leave-one-out trains on (normal rows - 1), and an Isolation Forest
# trained on a single row has nothing to compare against.
MIN_NORMAL_ROWS = 3
SWEEP = ["auto", 0.05, 0.1, 0.2, 0.3]


def parse_contamination(value):
    """'auto' stays a string; anything else becomes a float in (0, 0.5]."""
    if value == "auto":
        return value
    value = float(value)
    if not 0 < value <= 0.5:
        raise argparse.ArgumentTypeError("contamination must be 'auto' or in (0, 0.5]")
    return value


def make_detector(contamination="auto", seed=0):
    return IsolationForest(n_estimators=200, contamination=contamination, random_state=seed)


def kind_of(label):
    """'attack' for attack-like labels, 'benign' for everything else."""
    return "attack" if label in baseline.ATTACK_LIKE else "benign"


def run(df, features, contamination="auto", seed=0):
    """Leave-one-out over the normal rows (see module docstring).

    Returns a dict:
      normal_flagged, normal_total   false positives on held-out normal flows
      per_class   {label: [flagged, scored]} for every non-normal label,
                  summed over all folds
      scores      anomaly score per row of df (higher = more anomalous)
      flagged     True/False per row of df
    Normal rows get the score from the fold where they were held out.
    Other rows are scored in every fold: their score is the mean over the
    folds, and they count as flagged if most folds flagged them, so the
    per-flow output agrees with the per-class table.
    """
    X = df[features].to_numpy(dtype=float)
    labels = df["label"].to_numpy()
    normal_idx = np.flatnonzero(labels == NORMAL)
    other_idx = np.flatnonzero(labels != NORMAL)
    if len(normal_idx) < MIN_NORMAL_ROWS:
        raise ValueError(f"need at least {MIN_NORMAL_ROWS} '{NORMAL}' rows, "
                         f"found {len(normal_idx)}")

    scores = np.zeros(len(df))
    flag_votes = np.zeros(len(df))
    per_class = {label: [0, 0] for label in sorted(set(labels[other_idx]))}
    normal_flagged = 0

    for i in normal_idx:
        train = normal_idx[normal_idx != i]
        detector = make_detector(contamination, seed).fit(X[train])

        held_out_flag = detector.predict(X[[i]])[0] == -1
        normal_flagged += held_out_flag
        scores[i] = -detector.score_samples(X[[i]])[0]
        flag_votes[i] = held_out_flag

        if len(other_idx):
            other_flags = detector.predict(X[other_idx]) == -1
            scores[other_idx] += -detector.score_samples(X[other_idx])
            flag_votes[other_idx] += other_flags
            for label, flag in zip(labels[other_idx], other_flags):
                per_class[label][0] += flag
                per_class[label][1] += 1

    folds = len(normal_idx)
    scores[other_idx] /= folds
    flag_votes[other_idx] /= folds

    return {
        "normal_flagged": int(normal_flagged),
        "normal_total": folds,
        "per_class": {label: [int(f), int(n)] for label, (f, n) in per_class.items()},
        "scores": scores,
        "flagged": flag_votes > 0.5,
    }


def summary_rates(res):
    """(share of attack-like flows flagged, false-positive rate on held-out
    normal flows). background is reported on its own line, not mixed in
    here, because it is scored once per fold and would swamp the few
    normal rows."""
    caught = scored = 0
    for label, (f, n) in res["per_class"].items():
        if kind_of(label) == "attack":
            caught, scored = caught + f, scored + n
    detection = caught / scored if scored else float("nan")
    return detection, res["normal_flagged"] / res["normal_total"]


# --- report ------------------------------------------------------------------

def print_report(df, res, contamination):
    folds = res["normal_total"]
    print(f"\n=== Isolation Forest, contamination={contamination}, "
          f"leave-one-out over {folds} normal flows ===\n")
    print(f"{'CLASS':<20}{'KIND':<8}{'FLAGGED':>12}{'RATE':>8}")
    print("-" * 48)
    nf, nt = res["normal_flagged"], res["normal_total"]
    print(f"{NORMAL + ' (held out)':<20}{'benign':<8}{f'{nf}/{nt}':>12}{nf / nt:>8.0%}"
          "   <- false positives")
    for label, (f, n) in res["per_class"].items():
        kind = kind_of(label)
        note = "   <- detections" if kind == "attack" else "   <- false positives"
        print(f"{label:<20}{kind:<8}{f'{f}/{n}':>12}{f / n:>8.0%}{note}")
    print(f"\n(non-normal flows are scored once per fold, so their totals are "
          f"rows x {folds})")

    detection, fp = summary_rates(res)
    print(f"\nAttack-like flows flagged: {detection:.1%}")
    print(f"Held-out normal flows flagged (false-positive rate): {fp:.1%}")

    print("\nMost anomalous flows (higher score = easier to isolate):")
    top = df.assign(score=res["scores"], flagged=res["flagged"])
    top = top.sort_values("score", ascending=False).head(10)
    print(f"{'LABEL':<16}{'SCORE':>7}{'FLAGGED':>9}{'PKTS':>7}{'BYTES':>9}{'DUR(s)':>9}")
    for _, r in top.iterrows():
        print(f"{r['label']:<16}{r['score']:>7.3f}{'yes' if r['flagged'] else 'no':>9}"
              f"{int(r['packets']):>7}{int(r['bytes']):>9}{float(r['duration']):>9.2f}")


def print_sweep(df, features, seed):
    """Show how much the results depend on the contamination setting."""
    print("\n=== How shaky is the threshold? Same data, different contamination ===\n")
    print(f"{'CONTAMINATION':<15}{'ATTACKS FLAGGED':>17}{'NORMAL FLAGGED':>16}")
    print("-" * 48)
    for value in SWEEP:
        detection, fp = summary_rates(run(df, features, value, seed))
        print(f"{str(value):<15}{detection:>17.1%}{fp:>16.1%}")
    print("\nA numeric contamination puts the flag threshold at that percentile of the "
          "training\nrows' scores. With only a few normal rows, that percentile is "
          "set by one or two\nflows, so the results jump around. And with very few "
          "training rows every score\nbunches up near 0.5, so even 'auto' cannot "
          "separate much. More normal captures\nare the real fix, not a better "
          "setting.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Isolation Forest trained on normal flows only.")
    parser.add_argument("--data", default=DEFAULT_DATA, help="flow CSV to use")
    parser.add_argument("--synthetic", action="store_true",
                        help="ignore --data and use the synthetic dataset")
    parser.add_argument("--contamination", type=parse_contamination, default="auto",
                        help="'auto' (default) or a fraction in (0, 0.5]")
    parser.add_argument("--synthetic-normal", type=int,
                        help="synthetic data only: how many normal rows to generate "
                             f"(default {DEFAULT_COUNTS[NORMAL]}, like the real data); "
                             "try 30 to see what more normal traffic would change")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("-o", "--output",
                        help="optional CSV: every flow with its anomaly score and flag")
    args = parser.parse_args(argv)

    df, synthetic = load_data(args.data, args.synthetic)
    if synthetic and args.synthetic_normal:
        counts = dict(DEFAULT_COUNTS, **{NORMAL: args.synthetic_normal})
        df = pd.DataFrame(build_synthetic_flows(counts))
    if synthetic:
        print("*** SYNTHETIC DATA: these are fake flows shaped like the README table. ***")
        print("*** The numbers below test the code, not Aegis. Real results need the   ***")
        print("*** real captures in data/combined_flows.csv.                           ***\n")
    else:
        print(f"Data: {args.data}")

    features, note = choose_features(df.columns)
    print(f"Features: {note} -> {', '.join(features)}")
    print(f"Rows per class: {df['label'].value_counts().to_dict()}")
    print(f"Training uses only the '{NORMAL}' rows; every other label is used for scoring only.")

    n_normal = int((df["label"] == NORMAL).sum())
    if n_normal < MIN_NORMAL_ROWS:
        print(f"\nOnly {n_normal} '{NORMAL}' rows: need at least {MIN_NORMAL_ROWS} to train on "
              f"some and hold one out. Capture more normal sessions first.")
        return None

    res = run(df, features, args.contamination, args.seed)
    print_report(df, res, args.contamination)
    print_sweep(df, features, args.seed)

    if args.output:
        out = df.assign(anomaly_score=np.round(res["scores"], 4), flagged=res["flagged"])
        folder = os.path.dirname(args.output)
        if folder:
            os.makedirs(folder, exist_ok=True)
        out.to_csv(args.output, index=False)
        print(f"\nWrote {len(out)} scored flows to {args.output}")
    return res


if __name__ == "__main__":
    main()
