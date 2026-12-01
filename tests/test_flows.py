"""
Tests for flows.py, using a tiny synthetic pcap built with scapy.

No real capture is needed: each test writes its own packets (with
hand-set timestamps) to a temporary pcap, runs extract_flows() on it,
and checks the numbers against what we know we put in.
"""

import csv
import statistics

from scapy.all import ARP, Ether, ICMP, IP, TCP, UDP, Raw, wrpcap

import flows

ATTACKER = "192.168.56.20"
VICTIM = "192.168.56.10"


def stamp(pkts, start=1000.0, gap=0.5):
    """Give packets fixed timestamps start, start+gap, start+2*gap, ..."""
    for i, p in enumerate(pkts):
        p.time = start + i * gap
    return pkts


def syn_scan_packets():
    """nmap-style SYN scan of three closed ports: attacker sends SYN,
    victim answers RST/ACK. Each probe is its own 2-packet flow."""
    pkts = []
    for port in (21, 80, 443):
        pkts.append(Ether() / IP(src=ATTACKER, dst=VICTIM) / TCP(sport=40000, dport=port, flags="S"))
        pkts.append(Ether() / IP(src=VICTIM, dst=ATTACKER) / TCP(sport=port, dport=40000, flags="RA"))
    return stamp(pkts, start=1000.0, gap=0.001)


def ssh_session_packets():
    """A short TCP session to port 22: handshake, a little data both ways,
    then FIN/ACK teardown. 8 packets, 0.5s apart -> 3.5s duration."""
    c = IP(src=ATTACKER, dst=VICTIM)
    s = IP(src=VICTIM, dst=ATTACKER)
    pkts = [
        Ether() / c / TCP(sport=50000, dport=22, flags="S"),
        Ether() / s / TCP(sport=22, dport=50000, flags="SA"),
        Ether() / c / TCP(sport=50000, dport=22, flags="A"),
        Ether() / s / TCP(sport=22, dport=50000, flags="PA") / Raw(b"SSH-2.0-OpenSSH_9.6\r\n"),
        Ether() / c / TCP(sport=50000, dport=22, flags="PA") / Raw(b"SSH-2.0-client\r\n"),
        Ether() / c / TCP(sport=50000, dport=22, flags="FA"),
        Ether() / s / TCP(sport=22, dport=50000, flags="FA"),
        Ether() / c / TCP(sport=50000, dport=22, flags="A"),
    ]
    return stamp(pkts, start=2000.0, gap=0.5)


def write_pcap(tmp_path, pkts, name="test.pcap"):
    path = tmp_path / name
    wrpcap(str(path), pkts)
    return str(path)


def by_endpoint_port(rows, port):
    """Find the single row whose endpoints mention :port."""
    matches = [r for r in rows if f":{port} " in r["endpoints"] + " "]
    assert len(matches) == 1, f"expected one flow on port {port}, got {matches}"
    return matches[0]


# --- flow grouping -----------------------------------------------------------

def test_flow_key_is_direction_independent():
    out = IP(src=ATTACKER, dst=VICTIM) / TCP(sport=50000, dport=22)
    back = IP(src=VICTIM, dst=ATTACKER) / TCP(sport=22, dport=50000)
    assert flows.flow_key(out) == flows.flow_key(back)


def test_flow_key_separates_protocols_and_ports():
    tcp = IP(src=ATTACKER, dst=VICTIM) / TCP(sport=50000, dport=22)
    udp = IP(src=ATTACKER, dst=VICTIM) / UDP(sport=50000, dport=22)
    other_port = IP(src=ATTACKER, dst=VICTIM) / TCP(sport=50001, dport=22)
    assert flows.flow_key(tcp) != flows.flow_key(udp)
    assert flows.flow_key(tcp) != flows.flow_key(other_port)


def test_syn_scan_gives_one_flow_per_probed_port(tmp_path):
    rows = flows.extract_flows(write_pcap(tmp_path, syn_scan_packets()), "portscan")
    assert len(rows) == 3
    for r in rows:
        assert r["packets"] == 2
        assert r["syns"] == 1          # the SYN counts; the RST/ACK reply does not
        assert r["proto"] == "TCP"
        assert r["label"] == "portscan"
        assert r["duration"] < 0.01    # scan probes are near-instant


def test_non_tcp_udp_and_non_ip_packets_are_skipped(tmp_path):
    pkts = syn_scan_packets() + stamp([
        Ether() / ARP(psrc=ATTACKER, pdst=VICTIM),
        Ether() / IP(src=ATTACKER, dst=VICTIM) / ICMP(),
    ], start=3000.0)
    rows = flows.extract_flows(write_pcap(tmp_path, pkts), "portscan")
    assert len(rows) == 3


# --- per-flow numbers --------------------------------------------------------

def test_session_counts_duration_and_syns(tmp_path):
    session = ssh_session_packets()
    expected_bytes = sum(len(p) for p in session)

    rows = flows.extract_flows(write_pcap(tmp_path, session), "normal")
    assert len(rows) == 1
    r = rows[0]
    assert r["packets"] == 8
    assert r["bytes"] == expected_bytes
    assert abs(r["duration"] - 3.5) < 1e-6
    # only the client's initial SYN counts; the server's SYN/ACK is excluded
    assert r["syns"] == 1


def test_mixed_capture_sorted_largest_flow_first(tmp_path):
    pkts = syn_scan_packets() + ssh_session_packets()
    rows = flows.extract_flows(write_pcap(tmp_path, pkts), "mixed")
    assert len(rows) == 4
    assert rows[0]["packets"] == 8
    assert by_endpoint_port(rows, 22)["packets"] == 8
    assert by_endpoint_port(rows, 443)["packets"] == 2


# --- richer features: direction, sizes, timing, flags ------------------------

def test_session_direction_split(tmp_path):
    session = ssh_session_packets()
    client = [p for p in session if p[IP].src == ATTACKER]
    server = [p for p in session if p[IP].src == VICTIM]

    r = flows.extract_flows(write_pcap(tmp_path, session), "normal")[0]
    assert r["dst_port"] == 22
    assert r["fwd_packets"] == len(client) == 5
    assert r["bwd_packets"] == len(server) == 3
    assert r["fwd_bytes"] == sum(len(p) for p in client)
    assert r["bwd_bytes"] == sum(len(p) for p in server)
    assert r["fwd_bytes"] + r["bwd_bytes"] == r["bytes"]


def test_session_sizes_timing_and_flags(tmp_path):
    session = ssh_session_packets()
    sizes = [len(p) for p in session]

    r = flows.extract_flows(write_pcap(tmp_path, session), "normal")[0]
    assert abs(r["pkt_size_mean"] - statistics.fmean(sizes)) < 0.01
    assert abs(r["pkt_size_std"] - statistics.pstdev(sizes)) < 0.01
    # packets are exactly 0.5s apart -> mean gap 0.5, no variation at all
    assert abs(r["iat_mean"] - 0.5) < 1e-6
    assert r["iat_std"] < 1e-6
    assert r["fins"] == 2      # one FIN/ACK from each side
    assert r["rsts"] == 0


def test_scan_probe_features(tmp_path):
    rows = flows.extract_flows(write_pcap(tmp_path, syn_scan_packets()), "portscan")
    assert sorted(r["dst_port"] for r in rows) == [21, 80, 443]
    for r in rows:
        assert r["fwd_packets"] == 1 and r["bwd_packets"] == 1
        assert r["rsts"] == 1      # closed port answers with RST/ACK
        assert r["fins"] == 0
        assert r["iat_mean"] < 0.01


def test_irregular_timing_has_higher_iat_std(tmp_path):
    """The reason iat_std exists: a script fires at a steady rhythm, a person
    does not. Same packets, two timing patterns, different iat_std."""
    steady = ssh_session_packets()                      # 0.5s, 0.5s, 0.5s, ...
    jittery = ssh_session_packets()
    for p, t in zip(jittery, [0.0, 0.1, 0.2, 3.0, 3.1, 9.0, 9.2, 9.3]):
        p.time = 2000.0 + t

    r_steady = flows.extract_flows(write_pcap(tmp_path, steady, "a.pcap"), "x")[0]
    r_jittery = flows.extract_flows(write_pcap(tmp_path, jittery, "b.pcap"), "x")[0]
    assert r_jittery["iat_std"] > r_steady["iat_std"] + 1.0
    # gaps 0.1,0.1,2.8,0.1,5.9,0.2,0.1 -> mean 9.3 / 7
    assert abs(r_jittery["iat_mean"] - 9.3 / 7) < 1e-6


def test_initiator_without_syn_is_first_sender(tmp_path):
    """UDP has no SYN, so whoever sent first counts as the initiator."""
    pkts = stamp([
        Ether() / IP(src=ATTACKER, dst=VICTIM) / UDP(sport=5353, dport=53) / Raw(b"q" * 30),
        Ether() / IP(src=VICTIM, dst=ATTACKER) / UDP(sport=53, dport=5353) / Raw(b"a" * 90),
    ], start=4000.0, gap=0.02)
    r = flows.extract_flows(write_pcap(tmp_path, pkts), "background")[0]
    assert r["dst_port"] == 53
    assert r["fwd_bytes"] == len(pkts[0])
    assert r["bwd_bytes"] == len(pkts[1])
    assert r["syns"] == 0 and r["fins"] == 0 and r["rsts"] == 0


def test_initiator_is_syn_sender_even_if_not_first_packet(tmp_path):
    """If the capture caught a stray server packet before the client's SYN,
    the SYN sender is still the initiator (so dst_port is 22, not 50000)."""
    session = ssh_session_packets()
    stray = Ether() / IP(src=VICTIM, dst=ATTACKER) / TCP(sport=22, dport=50000, flags="A")
    stray.time = 1999.0
    r = flows.extract_flows(write_pcap(tmp_path, [stray] + session), "normal")[0]
    assert r["dst_port"] == 22
    assert r["fwd_packets"] == 5 and r["bwd_packets"] == 4


def test_single_packet_flow_has_zero_timing(tmp_path):
    pkt = stamp([Ether() / IP(src=ATTACKER, dst=VICTIM) / TCP(sport=40001, dport=8080, flags="S")])
    r = flows.extract_flows(write_pcap(tmp_path, pkt), "portscan")[0]
    assert r["iat_mean"] == 0.0 and r["iat_std"] == 0.0
    assert r["pkt_size_std"] == 0.0
    assert r["bwd_packets"] == 0


# --- CLI ---------------------------------------------------------------------

def test_cli_writes_csv(tmp_path, capsys):
    pcap = write_pcap(tmp_path, syn_scan_packets() + ssh_session_packets())
    out_csv = tmp_path / "out" / "mixed_flows.csv"

    flows.main([pcap, "mixed", "-o", str(out_csv)])

    with open(out_csv, newline="") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == flows.FIELDNAMES
        rows = list(reader)
    assert "iat_mean" in flows.FIELDNAMES
    assert flows.FIELDNAMES[:6] == ["endpoints", "proto", "packets", "bytes", "duration", "syns"]
    assert flows.FIELDNAMES[-1] == "label"
    assert len(rows) == 4
    assert {r["label"] for r in rows} == {"mixed"}
    assert "ENDPOINTS" in capsys.readouterr().out   # the table is still printed
