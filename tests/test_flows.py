"""
Tests for flows.py, using a tiny synthetic pcap built with scapy.

No real capture is needed: each test writes its own packets (with
hand-set timestamps) to a temporary pcap, runs extract_flows() on it,
and checks the numbers against what we know we put in.
"""

import csv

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


# --- CLI ---------------------------------------------------------------------

def test_cli_writes_csv(tmp_path, capsys):
    pcap = write_pcap(tmp_path, syn_scan_packets() + ssh_session_packets())
    out_csv = tmp_path / "out" / "mixed_flows.csv"

    flows.main([pcap, "mixed", "-o", str(out_csv)])

    with open(out_csv, newline="") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == flows.FIELDNAMES
        rows = list(reader)
    assert len(rows) == 4
    assert {r["label"] for r in rows} == {"mixed"}
    assert "ENDPOINTS" in capsys.readouterr().out   # the table is still printed
