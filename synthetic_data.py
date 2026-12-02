"""
synthetic_data.py — a SYNTHETIC stand-in for the real flow dataset.

The real captures (data/*_flows.csv) live on my lab machines and are not
committed to this repo. So that evaluate.py (and its tests) can run
anywhere, this script generates fake flows whose shapes copy the
"Current data" table in the README:

  label            what the fake flows look like
  portscan         1-2 packets, ~120 bytes, ~0 s, random low port, RST reply
  attack           ~25 packets, ~4.6 KB, ~2.6 s, port 22
  normal           ~2,700 packets, ~285 KB, ~100 s, port 22
  background       3 UDP packets, ~540 bytes, ~6 s, port 1900 (SSDP)
  attack_blocked   ~40 packets, ~6.4 KB; half finish in a few seconds, half
                   hang for ~100 s after the firewall drop (the bimodal
                   shape that makes the baseline miss half of them)

The default counts (20 portscan, 6 attack, 4 normal, 5 attack_blocked,
1 background = 36 rows) roughly follow balanced_flows.csv.

THIS IS NOT REAL TRAFFIC. Numbers computed on it say whether the code
works, not how well Aegis detects attacks. Real results need the real
captures. The output file is deliberately NOT named *_flows.csv, so
merge.py never mixes it into the real dataset.

Usage:
    python synthetic_data.py                      # writes data/synthetic_dataset.csv
    python synthetic_data.py -o some/other.csv --seed 3
"""

import argparse
import csv
import os

import numpy as np

from flows import FIELDNAMES

DEFAULT_COUNTS = {
    "portscan": 20,
    "attack": 6,
    "normal": 4,
    "attack_blocked": 5,
    "background": 1,
}

DEFAULT_OUTPUT = os.path.join("data", "synthetic_dataset.csv")


def make_flow(rng, label):
    """One fake flow of the given label, as a dict of numeric features."""
    proto, syns, fins, rsts = "TCP", 1, 0, 0

    if label == "portscan":
        packets = int(rng.choice([1, 2], p=[0.1, 0.9]))
        bytes_ = 60 * packets + int(rng.integers(0, 10))
        duration = 0.0 if packets == 1 else float(rng.uniform(0.0002, 0.002))
        dst_port = int(rng.integers(1, 1025))
        rsts = packets - 1          # closed port answers with RST
    elif label == "attack":
        packets = int(rng.normal(25, 4))
        bytes_ = int(rng.normal(4600, 600))
        duration = float(abs(rng.normal(2.6, 0.6)))
        dst_port, fins = 22, int(rng.integers(1, 3))
    elif label == "normal":
        packets = int(rng.normal(2700, 800))
        bytes_ = int(rng.normal(285000, 80000))
        duration = float(abs(rng.normal(100, 30)))
        dst_port, fins = 22, 2
    elif label == "background":
        proto, syns = "UDP", 0
        packets, bytes_ = 3, int(rng.normal(537, 20))
        duration = float(rng.normal(6.0, 0.3))
        dst_port = 1900
    elif label == "attack_blocked":
        packets = int(rng.normal(40, 10))
        bytes_ = int(rng.normal(6400, 1500))
        # firewall drop: some attempts give up quickly, others hang and retry
        if rng.random() < 0.5:
            duration = float(rng.uniform(3, 8))
        else:
            duration = float(rng.uniform(90, 115))
        dst_port, rsts = 22, int(rng.integers(0, 2))
    else:
        raise ValueError(f"unknown label: {label}")

    packets = max(packets, 1)
    bytes_ = max(bytes_, 60 * packets)

    # split traffic between the two directions
    if label == "background":
        fwd_packets = packets               # broadcast, nobody answers
    else:
        fwd_packets = max(1, round(packets * rng.uniform(0.45, 0.6)))
    bwd_packets = packets - fwd_packets
    fwd_bytes = round(bytes_ * fwd_packets / packets)
    bwd_bytes = bytes_ - fwd_bytes

    size_mean = bytes_ / packets
    iat_mean = duration / (packets - 1) if packets > 1 else 0.0

    return {
        "proto": proto,
        "packets": packets,
        "bytes": bytes_,
        "duration": round(duration, 6),
        "syns": syns,
        "dst_port": dst_port,
        "fwd_packets": fwd_packets,
        "bwd_packets": bwd_packets,
        "fwd_bytes": fwd_bytes,
        "bwd_bytes": bwd_bytes,
        "pkt_size_mean": round(size_mean, 2),
        "pkt_size_std": round(size_mean * rng.uniform(0.1, 0.8), 2) if packets > 1 else 0.0,
        "iat_mean": round(iat_mean, 6),
        "iat_std": round(iat_mean * rng.uniform(0.2, 1.5), 6) if packets > 2 else 0.0,
        "fins": fins,
        "rsts": rsts,
    }


def build_synthetic_flows(counts=None, seed=0):
    """Return a list of fake flow rows with the same columns as flows.py
    writes. Same seed -> same rows."""
    counts = counts or DEFAULT_COUNTS
    rng = np.random.default_rng(seed)
    rows = []
    for label, n in counts.items():
        for _ in range(n):
            row = {"endpoints": f"synthetic-{len(rows)}"}
            row.update(make_flow(rng, label))
            row["label"] = label
            rows.append(row)
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description="Write a SYNTHETIC flow dataset.")
    parser.add_argument("-o", "--output", default=DEFAULT_OUTPUT)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args(argv)

    rows = build_synthetic_flows(seed=args.seed)
    folder = os.path.dirname(args.output)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(args.output, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} SYNTHETIC rows to {args.output} (not real traffic)")


if __name__ == "__main__":
    main()
