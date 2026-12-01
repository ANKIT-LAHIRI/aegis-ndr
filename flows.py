"""
flows.py — turn a .pcap capture into one row per network flow.

A "flow" here is one conversation: every packet between the same two
(IP, port) endpoints over the same protocol, in either direction.
Each flow becomes one row, tagged with the label you pass in (attack,
normal, portscan, ...).

Columns per flow:
  endpoints, proto       who talked to whom, over TCP or UDP
  packets, bytes         totals in both directions
  duration               seconds from first to last packet
  syns                   pure SYNs (connection attempts; SYN/ACK not counted)
  dst_port               the responder's port (22 = SSH, 80 = web, ...)
  fwd_packets, fwd_bytes initiator -> responder
  bwd_packets, bwd_bytes responder -> initiator
  pkt_size_mean, pkt_size_std   how big packets are, and how much that varies
  iat_mean, iat_std      inter-arrival time: seconds between consecutive
                         packets, and how regular that gap is
  fins, rsts             packets with the FIN / RST flag set

The "initiator" is whoever sent the first pure SYN (the TCP client). If a
flow has no SYN (UDP, or a capture that started mid-connection), the sender
of the first packet seen is treated as the initiator instead.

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
import statistics
from collections import defaultdict

from scapy.all import rdpcap, IP, TCP, UDP

FIELDNAMES = [
    "endpoints", "proto", "packets", "bytes", "duration", "syns",
    "dst_port", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes",
    "pkt_size_mean", "pkt_size_std", "iat_mean", "iat_std", "fins", "rsts",
    "label",
]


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


def ports(pkt):
    """(sport, dport) of a TCP or UDP packet."""
    layer = pkt[TCP] if TCP in pkt else pkt[UDP]
    return layer.sport, layer.dport


def is_pure_syn(pkt):
    """A connection attempt: SYN set, ACK not set (so the server's SYN/ACK
    reply does not count)."""
    return TCP in pkt and pkt[TCP].flags.S and not pkt[TCP].flags.A


def initiator_of(pkts):
    """(ip, port) of the side that started the conversation: the sender of
    the first pure SYN, or of the first packet if there is no SYN."""
    first = next((p for p in pkts if is_pure_syn(p)), pkts[0])
    return (first[IP].src, ports(first)[0])


def mean_std(values):
    """Mean and population std of a list; (0.0, 0.0) if it is empty."""
    if not values:
        return 0.0, 0.0
    return statistics.fmean(values), statistics.pstdev(values)


def flow_features(pkts):
    """Compute every numeric feature for one flow's packets (in capture
    order). Returned as a dict; extract_flows() adds endpoints and label."""
    initiator = initiator_of(pkts)
    sizes = [len(p) for p in pkts]
    times = [float(p.time) for p in pkts]
    gaps = [later - earlier for earlier, later in zip(times, times[1:])]

    fwd = [p for p in pkts if (p[IP].src, ports(p)[0]) == initiator]
    bwd = [p for p in pkts if (p[IP].src, ports(p)[0]) != initiator]
    # the responder's port is the destination port of any initiator packet
    dst_port = ports(fwd[0])[1]

    size_mean, size_std = mean_std(sizes)
    iat_mean, iat_std = mean_std(gaps)

    return {
        "packets": len(pkts),
        "bytes": sum(sizes),
        "duration": times[-1] - times[0],
        "syns": sum(1 for p in pkts if is_pure_syn(p)),
        "dst_port": dst_port,
        "fwd_packets": len(fwd),
        "bwd_packets": len(bwd),
        "fwd_bytes": sum(len(p) for p in fwd),
        "bwd_bytes": sum(len(p) for p in bwd),
        "pkt_size_mean": round(size_mean, 2),
        "pkt_size_std": round(size_std, 2),
        "iat_mean": round(iat_mean, 6),
        "iat_std": round(iat_std, 6),
        "fins": sum(1 for p in pkts if TCP in p and p[TCP].flags.F),
        "rsts": sum(1 for p in pkts if TCP in p and p[TCP].flags.R),
    }


def extract_flows(pcap_path, label="unknown"):
    """Read a pcap and return a list of flow rows (dicts with FIELDNAMES keys),
    sorted by packet count, largest first."""
    packets = rdpcap(pcap_path)
    flows = group_packets(packets)

    rows = []
    for key, pkts in flows.items():
        ip_a, port_a, ip_b, port_b, proto = key
        row = {"endpoints": f"{ip_a}:{port_a} <-> {ip_b}:{port_b}", "proto": proto}
        row.update(flow_features(pkts))
        row["label"] = label
        rows.append(row)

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
