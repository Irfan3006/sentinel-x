"""Tests for packet parsing, flow extraction, anomaly detection, PCAP upload, and Suricata correlation."""
from pathlib import Path
import time
from fastapi.testclient import TestClient
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP

from app.detection.rules_engine import evaluate_flow_heuristics
from app.detection.suricata import load_suricata_eve_alerts
from app.monitoring.flow_extractor import extract_flows_from_packets
from app.monitoring.packet_parser import parse_scapy_packet

ROOT = Path(__file__).resolve().parents[2]


def test_packet_parsing_and_flow_extraction_scenarios():
    now = time.time()
    parsed = []

    # Scenario 1: Normal DNS + HTTPS
    p_dns = IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=51001, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.org"))
    p_dns.time = now
    parsed.append(parse_scapy_packet(p_dns, 1))

    for i in range(4):
        p_web = IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=52000, dport=443, flags="PA")
        p_web.time = now + i * 0.2
        parsed.append(parse_scapy_packet(p_web, 2 + i))

    # Scenario 2: Simulated Port Scan (12 ports)
    for idx, dport in enumerate(range(20, 32)):
        p_scan = IP(src="10.50.0.5", dst="192.168.1.50") / TCP(sport=44444, dport=dport, flags="S")
        p_scan.time = now + idx * 0.01
        parsed.append(parse_scapy_packet(p_scan, 10 + idx))

    # Scenario 3: Simulated DoS SYN flood (30 SYN packets rapidly)
    for idx in range(30):
        p_dos = IP(src="10.50.0.77", dst="192.168.1.50") / TCP(sport=55555, dport=80, flags="S")
        p_dos.time = now + idx * 0.002
        parsed.append(parse_scapy_packet(p_dos, 30 + idx))

    # Scenario 4: Simulated SSH Brute Force (6 flows to port 22)
    for idx in range(6):
        p_s = IP(src="10.50.0.88", dst="192.168.1.50") / TCP(sport=46000 + idx, dport=22, flags="S")
        p_r = IP(src="10.50.0.88", dst="192.168.1.50") / TCP(sport=46000 + idx, dport=22, flags="RA")
        p_s.time = now + idx * 0.3
        p_r.time = now + idx * 0.3 + 0.02
        parsed.extend([parse_scapy_packet(p_s, 70 + idx * 2), parse_scapy_packet(p_r, 71 + idx * 2)])

    flows = extract_flows_from_packets(parsed)
    assert len(flows) > 0

    labels_by_src = {}
    for f in flows:
        res = evaluate_flow_heuristics(f)
        labels_by_src.setdefault(f["src_ip"], set()).add(res["predicted_label"])

    assert "BENIGN" in labels_by_src["192.168.1.10"]
    assert "PORT_SCAN" in labels_by_src["10.50.0.5"]
    assert "DOS" in labels_by_src["10.50.0.77"]
    assert "BRUTE_FORCE" in labels_by_src["10.50.0.88"]


def test_suricata_eve_correlation():
    eve_sample = ROOT / "data" / "samples" / "lab_suricata_eve_sample.json"
    res = load_suricata_eve_alerts(str(eve_sample))
    assert res["status"] == "REAL IMPLEMENTATION"
    assert len(res["alerts"]) == 2

    flow = {
        "src_ip": "10.99.0.50",
        "dst_ip": "192.168.10.10",
        "dst_port": 22,
        "protocol": "TCP",
        "packet_count": 2,
        "byte_count": 120,
        "packets_per_sec": 5.0,
        "bytes_per_sec": 300.0,
        "syn_count": 1,
        "ack_count": 0,
        "rst_count": 0,
        "unique_dst_ports_by_src": 1,
        "features_json": {},
    }
    det = evaluate_flow_heuristics(flow, suricata_alerts=res["alerts"])
    assert det["detection_source"] == "SURICATA_EVE"
    assert det["predicted_label"] == "PORT_SCAN"


def test_pcap_upload_and_analysis_e2e(client: TestClient, admin_headers: dict):
    pcap_path = ROOT / "data" / "samples" / "lab_mixed_traffic.pcap"
    assert pcap_path.is_file()

    with pcap_path.open("rb") as fh:
        up = client.post(
            "/api/pcap/upload",
            files={"file": ("lab_mixed_traffic.pcap", fh, "application/octet-stream")},
            headers=admin_headers,
        )
    assert up.status_code == 200, up.text
    session_id = up.json()["session_id"]

    ana = client.post("/api/pcap/analyze", json={"session_id": session_id}, headers=admin_headers)
    assert ana.status_code == 200, ana.text

    # In TestClient, BackgroundTasks run synchronously after endpoint completes
    res = client.get(f"/api/pcap/{session_id}/results", headers=admin_headers)
    assert res.status_code == 200
    body = res.json()
    assert body["session"]["status"] == "COMPLETED"
    assert body["session"]["total_packets"] > 50
    assert body["session"]["malicious_count"] >= 3
    categories = {d["attack_category"] for d in body["detections"]}
    assert "PORT_SCAN" in categories
    assert "DOS" in categories
