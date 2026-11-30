"""
flows.py — turn a .pcap capture into one row per network flow.

A "flow" here is one conversation: every packet between the same two
(IP, port) endpoints over the same protocol, in either direction.
Each flow becomes a row with packets, bytes, duration and SYN count,
tagged with the label you pass in (attack, normal, portscan, ...).

Usage:
    python flows.py capture.pcap attack
    python flows.py capture.pcap attack -o data/attack_flows.csv

If -o is not given, the CSV goes to data/<label>_flows.csv, which is
where merge.py looks for it.

The extraction logic lives in extract_flows() so it can be reused
(by tests now, and later by the API) without running the CLI.
"""

import argparse
import csv
import os
from collections import defaultdict

from scapy.all import rdpcap, IP, TCP, UDP

FIELDNAMES = ["endpoints", "proto", "packets", "bytes", "duration", "syns", "label"]


def flow_key(pkt):
    """Return a direction-independent key identifying which conversation
    this packet belongs to."""
    ip = pkt[IP]
    if TCP in pkt:
        proto, sport, dport = "TCP", pkt[TCP].sport, pkt[TCP].dport
    elif UDP in pkt:
        proto, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport
    else:
        return None
    a = (ip.src, sport)
    b = (ip.dst, dport)
    left, right = sorted([a, b])
    return (left[0], left[1], right[0], right[1], proto)


def group_packets(packets):
    """Bucket packets by flow key. Non-IP packets (e.g. ARP) and IP packets
    that are neither TCP nor UDP (e.g. ICMP) are skipped."""
    flows = defaultdict(list)
    for pkt in packets:
        if IP not in pkt:
            continue
        key = flow_key(pkt)
        if key:
            flows[key].append(pkt)
    return flows


def extract_flows(pcap_path, label="unknown"):
    """Read a pcap and return a list of flow rows (dicts with FIELDNAMES keys),
    sorted by packet count, largest first."""
    packets = rdpcap(pcap_path)
    flows = group_packets(packets)

    rows = []
    for key, pkts in flows.items():
        src_ip, src_port, dst_ip, dst_port, proto = key
        duration = float(pkts[-1].time - pkts[0].time)
        total_bytes = sum(len(p) for p in pkts)
        syn_count = sum(1 for p in pkts if TCP in p and p[TCP].flags.S and not p[TCP].flags.A)
        rows.append({
            "endpoints": f"{src_ip}:{src_port} <-> {dst_ip}:{dst_port}",
            "proto": proto,
            "packets": len(pkts),
            "bytes": total_bytes,
            "duration": duration,
            "syns": syn_count,
            "label": label,
        })

    rows.sort(key=lambda r: r["packets"], reverse=True)
    return rows


def print_table(rows):
    print(f"{'ENDPOINTS':<40}{'PROTO':<6}{'PKTS':>5}{'BYTES':>8}{'DUR(s)':>8}{'SYN':>4}")
    print("-" * 78)
    for r in rows:
        print(f"{r['endpoints']:<40}{r['proto']:<6}{r['packets']:>5}"
              f"{r['bytes']:>8}{r['duration']:>8.2f}{r['syns']:>4}")


def write_csv(rows, out_path):
    folder = os.path.dirname(out_path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(out_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        for r in rows:
            writer.writerow(r)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Extract labelled flows from a pcap.")
    parser.add_argument("pcap", help="input .pcap file")
    parser.add_argument("label", nargs="?", default="unknown",
                        help="label for every flow in this capture (default: unknown)")
    parser.add_argument("-o", "--output",
                        help="output CSV path (default: data/<label>_flows.csv)")
    args = parser.parse_args(argv)

    out_path = args.output or os.path.join("data", f"{args.label}_flows.csv")

    rows = extract_flows(args.pcap, args.label)
    print(f"Grouped into {len(rows)} flows\n")
    print_table(rows)
    write_csv(rows, out_path)
    print(f"\nSaved {len(rows)} flows to {out_path}")


if __name__ == "__main__":
    main()
