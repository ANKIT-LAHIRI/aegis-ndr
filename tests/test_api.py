"""Tests for train_and_save.py, api/detector.py and the FastAPI service.

The model used here is trained on the SYNTHETIC dataset, so these tests
check that the plumbing works (upload -> flows -> rules + model -> JSON),
not that the predictions are any good.
"""

import pandas as pd
import pytest
from fastapi.testclient import TestClient
from scapy.all import ARP, Ether, wrpcap

import train_and_save
from api import detector, main
from evaluate import RICH_FEATURES
from synthetic_data import build_synthetic_flows
from test_flows import ssh_session_packets, syn_scan_packets


@pytest.fixture(scope="module")
def model_file(tmp_path_factory):
    path = tmp_path_factory.mktemp("models") / "flow_model.joblib"
    df = pd.DataFrame(build_synthetic_flows())
    train_and_save.train_and_save(df, str(path), trained_on="synthetic")
    return str(path)


@pytest.fixture
def client(model_file, monkeypatch):
    monkeypatch.setenv("AEGIS_MODEL", model_file)
    with TestClient(main.app) as c:   # "with" runs startup, which loads the model
        yield c


@pytest.fixture
def client_no_model(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_MODEL", str(tmp_path / "missing.joblib"))
    with TestClient(main.app) as c:
        yield c


def pcap_bytes(tmp_path, pkts):
    path = tmp_path / "upload.pcap"
    wrpcap(str(path), pkts)
    return path.read_bytes()


def upload(client, data, name="capture.pcap"):
    return client.post("/analyze", files={"file": (name, data, "application/octet-stream")})


# --- train_and_save ----------------------------------------------------------

def test_bundle_round_trip(model_file):
    bundle = train_and_save.load_bundle(model_file)
    assert bundle["features"] == RICH_FEATURES
    assert bundle["trained_on"] == "synthetic"
    assert set(bundle["classes"]) == {"attack", "attack_blocked", "background",
                                      "normal", "portscan"}
    assert hasattr(bundle["model"], "predict_proba")


def test_load_bundle_missing_file_returns_none(tmp_path):
    assert train_and_save.load_bundle(str(tmp_path / "nope.joblib")) is None


def test_old_csv_trains_on_original_four_features(tmp_path):
    df = pd.DataFrame(build_synthetic_flows())[["packets", "bytes", "duration", "syns", "label"]]
    bundle = train_and_save.train_and_save(df, str(tmp_path / "m.joblib"))
    assert bundle["features"] == ["packets", "bytes", "duration", "syns"]


# --- detector ----------------------------------------------------------------

@pytest.mark.parametrize("rule, model_label, expected", [
    ("suspicious_scan", "portscan", "high"),
    ("suspicious_scan", "normal", "medium"),
    ("normal", "attack_blocked", "medium"),
    ("normal", "background", None),
    ("normal", "normal", None),
    ("suspicious_bruteforce", None, "medium"),   # no model loaded
    ("normal", None, None),
])
def test_severity_counts_votes(rule, model_label, expected):
    assert detector.severity(rule, model_label) == expected


def test_analyze_rows_without_model_uses_rules_only():
    rows = [r for r in build_synthetic_flows() if r["label"] == "portscan"][:3]
    flows, alerts, summary = detector.analyze_rows(rows)
    assert all(f["model_label"] is None for f in flows)
    assert len(alerts) == 3
    assert all(a["severity"] == "medium" and a["rule"] == "suspicious_scan" for a in alerts)
    assert summary["by_model"] == {}


def test_analyze_rows_puts_high_alerts_first(model_file):
    bundle = train_and_save.load_bundle(model_file)
    rows = build_synthetic_flows()
    _, alerts, summary = detector.analyze_rows(rows, bundle)
    levels = [a["severity"] for a in alerts]
    assert levels == sorted(levels, key=lambda s: s != "high")
    assert sum(summary["alerts_by_severity"].values()) == len(alerts)


# --- API ---------------------------------------------------------------------

def test_health_with_model(client, model_file):
    body = client.get("/health").json()
    assert body["status"] == "ok"
    assert body["model_loaded"] is True
    assert body["model_path"] == model_file
    assert body["model"]["trained_on"] == "synthetic"


def test_health_without_model(client_no_model):
    body = client_no_model.get("/health").json()
    assert body["model_loaded"] is False
    assert body["model"] is None


def test_analyze_scan_and_session(client, tmp_path):
    data = pcap_bytes(tmp_path, syn_scan_packets() + ssh_session_packets())
    response = upload(client, data)
    assert response.status_code == 200
    body = response.json()

    assert body["filename"] == "capture.pcap"
    assert body["summary"]["flows"] == 4          # 3 scan probes + 1 session
    assert len(body["flows"]) == 4
    for flow in body["flows"]:
        assert "label" not in flow
        assert flow["model_label"] in body["model"]["classes"]
        assert 0 < flow["model_confidence"] <= 1

    probes = [f for f in body["flows"] if f["packets"] == 2]
    assert len(probes) == 3
    assert all(f["rule"] == "suspicious_scan" for f in probes)
    assert body["summary"]["by_rule"]["suspicious_scan"] == 3

    alerted = {a["flow_index"] for a in body["alerts"]}
    for i, flow in enumerate(body["flows"]):
        assert (i in alerted) == (flow["severity"] is not None)


def test_analyze_without_model_still_works(client_no_model, tmp_path):
    data = pcap_bytes(tmp_path, syn_scan_packets())
    body = upload(client_no_model, data).json()
    assert body["model"] is None
    assert len(body["alerts"]) == 3
    assert all(a["severity"] == "medium" for a in body["alerts"])


def test_analyze_capture_with_no_tcp_or_udp(client, tmp_path):
    data = pcap_bytes(tmp_path, [Ether() / ARP()])
    body = upload(client, data).json()
    assert body["summary"]["flows"] == 0
    assert body["flows"] == [] and body["alerts"] == []


def test_analyze_rejects_non_pcap(client):
    response = upload(client, b"this is not a capture file", name="notes.txt")
    assert response.status_code == 400
    assert "pcap" in response.json()["detail"]


def test_analyze_rejects_empty_file(client):
    response = upload(client, b"")
    assert response.status_code == 400


def test_analyze_rejects_too_large(client, tmp_path, monkeypatch):
    monkeypatch.setattr(main, "MAX_UPLOAD_BYTES", 100)
    monkeypatch.setattr(main, "CHUNK", 64)
    data = pcap_bytes(tmp_path, syn_scan_packets())
    assert len(data) > 100
    assert upload(client, data).status_code == 413


def test_analyze_requires_a_file(client):
    assert client.post("/analyze").status_code == 422


# --- dashboard ---------------------------------------------------------------

def test_dashboard_page_is_served(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    page = response.text
    assert 'id="upload-form"' in page
    assert 'id="flows"' in page
    assert "/static/app.js" in page


def test_dashboard_script_is_served(client):
    response = client.get("/static/app.js")
    assert response.status_code == 200
    script = response.text
    # the page talks to the same endpoints the tests above check
    assert '"/analyze"' in script and '"/health"' in script
    # server values go in as text, never as HTML
    assert ".innerHTML" not in script


def test_dashboard_not_in_api_docs(client):
    paths = client.get("/openapi.json").json()["paths"]
    assert "/" not in paths
    assert "/analyze" in paths
