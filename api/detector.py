"""
api/detector.py — turn extracted flow rows into predictions and alerts.

Kept separate from main.py so the detection logic is plain functions
that can be tested without starting a web server.

Two detectors look at every flow:
  1. the hand-written rules from baseline.py (no training, explainable)
  2. the saved random forest from train_and_save.py (if a model file exists)

Alert severity is decided by how many of them think the flow is an attack:
  both agree         -> "high"
  only one of them   -> "medium"
  neither            -> no alert
With no model loaded, the rules are the only opinion, so a rule hit is
"medium". This is a simple voting scheme, not a risk score: it only says
how much the two detectors agree, which is the most honest thing it can
say with this little training data.
"""

from collections import Counter

import numpy as np

import baseline

# What each rule means, in words, for the alert "reasons".
RULE_DESCRIPTIONS = {
    "suspicious_scan": "rule: very few packets and near-zero duration (port-scan shape)",
    "suspicious_bruteforce": "rule: moderate packets, short duration, few bytes (brute-force shape)",
}


def model_predict(rows, bundle):
    """(labels, confidences) from the saved model, one per row. The input
    columns are built in the exact order stored in the bundle."""
    features = bundle["features"]
    X = np.array([[float(row[f]) for f in features] for row in rows])
    model = bundle["model"]
    probabilities = model.predict_proba(X)
    labels = model.classes_[probabilities.argmax(axis=1)]
    return [str(label) for label in labels], [float(p) for p in probabilities.max(axis=1)]


def severity(rule, model_label):
    """'high', 'medium' or None. model_label is None when no model is loaded."""
    votes = int(rule != "normal")
    if model_label is not None:
        votes += int(model_label in baseline.ATTACK_LIKE)
    if votes == 2:
        return "high"
    if votes == 1:
        return "medium"
    return None


def analyze_rows(rows, bundle=None):
    """Run both detectors over flow rows from flows.extract_flows().

    Returns (flows, alerts, summary):
      flows    every input row plus rule, model_label, model_confidence
               and severity (None if no alert)
      alerts   one entry per flow that got a severity, highest first
      summary  counts per rule result, per model label and per severity
    """
    if bundle is not None and rows:
        model_labels, confidences = model_predict(rows, bundle)
    else:
        model_labels = confidences = [None] * len(rows)

    flows, alerts = [], []
    for i, row in enumerate(rows):
        rule = baseline.classify(row)
        label, confidence = model_labels[i], confidences[i]
        level = severity(rule, label)

        flows.append(dict(row, rule=rule, model_label=label,
                          model_confidence=None if confidence is None else round(confidence, 3),
                          severity=level))
        if level is None:
            continue

        reasons = []
        if rule != "normal":
            reasons.append(RULE_DESCRIPTIONS[rule])
        if label in baseline.ATTACK_LIKE:
            reasons.append(f"model: predicts '{label}' (confidence {confidence:.0%})")
        elif label is not None:
            reasons.append(f"model disagrees: predicts '{label}' (confidence {confidence:.0%})")
        alerts.append({"flow_index": i, "endpoints": row["endpoints"], "severity": level,
                       "rule": rule, "model_label": label, "reasons": reasons})

    alerts.sort(key=lambda a: a["severity"] != "high")   # high first, order kept otherwise
    summary = {
        "flows": len(flows),
        "by_rule": dict(Counter(f["rule"] for f in flows)),
        "by_model": dict(Counter(f["model_label"] for f in flows if f["model_label"])),
        "alerts_by_severity": dict(Counter(a["severity"] for a in alerts)),
    }
    return flows, alerts, summary
