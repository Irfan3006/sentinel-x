"""Generate authorized local lab sample PCAP, CSV datasets, and Suricata eve.json for testing and demos."""
from pathlib import Path
import random
import time
import pandas as pd
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.utils import wrpcap

ROOT = Path(__file__).resolve().parents[1]
SAMPLES_DIR = ROOT / "data" / "samples"


def generate_lab_pcap() -> Path:
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    packets = []
    base_ts = time.time() - 120.0

    # 1. Normal DNS + HTTPS/HTTP traffic
    for i in range(12):
        pkt_dns = IP(src="192.168.10.20", dst="8.8.8.8") / UDP(sport=51000 + i, dport=53) / DNS(rd=1, qd=DNSQR(qname="api.university-lab.local"))
        pkt_dns.time = base_ts + i * 0.5
        packets.append(pkt_dns)

        pkt_syn = IP(src="192.168.10.20", dst="93.184.216.34") / TCP(sport=52000 + i, dport=443, flags="S")
        pkt_syn.time = base_ts + i * 0.5 + 0.05
        pkt_ack = IP(src="192.168.10.20", dst="93.184.216.34") / TCP(sport=52000 + i, dport=443, flags="PA") / b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        pkt_ack.time = base_ts + i * 0.5 + 0.1
        packets.extend([pkt_syn, pkt_ack])

    # 2. Simulated Port Scan (10.99.0.50 -> 192.168.10.10 across 15 ports)
    scan_ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5432, 8080]
    for idx, port in enumerate(scan_ports):
        p = IP(src="10.99.0.50", dst="192.168.10.10") / TCP(sport=44100, dport=port, flags="S")
        p.time = base_ts + 20.0 + idx * 0.02
        packets.append(p)

    # 3. Simulated SYN Flood DoS (10.99.0.77 -> 192.168.10.10:80)
    for i in range(35):
        p = IP(src="10.99.0.77", dst="192.168.10.10") / TCP(sport=55000, dport=80, flags="S")
        p.time = base_ts + 35.0 + i * 0.005
        packets.append(p)

    # 4. Simulated SSH Brute Force (10.99.0.88 -> 192.168.10.10:22 across 7 flows)
    for attempt in range(7):
        s = IP(src="10.99.0.88", dst="192.168.10.10") / TCP(sport=46000 + attempt, dport=22, flags="S")
        s.time = base_ts + 50.0 + attempt * 0.4
        r = IP(src="10.99.0.88", dst="192.168.10.10") / TCP(sport=46000 + attempt, dport=22, flags="RA")
        r.time = base_ts + 50.0 + attempt * 0.4 + 0.05
        packets.extend([s, r])

    out_path = SAMPLES_DIR / "lab_mixed_traffic.pcap"
    wrpcap(str(out_path), packets)
    return out_path


def generate_cic_sample_csv() -> Path:
    rng = random.Random(42)
    rows = []

    def add_row(src_ip, dst_ip, sport, dport, proto, dur_us, pkts, bytes_len, syn, ack, fin, rst, label):
        dur_s = max(dur_us / 1_000_000.0, 0.005)
        rows.append(
            {
                "Source IP": src_ip,
                "Destination IP": dst_ip,
                "Source Port": sport,
                "Destination Port": dport,
                "Protocol": proto,
                "Flow Duration": dur_us,
                "Total Fwd Packets": pkts,
                "Total Length of Fwd Packets": bytes_len,
                "Flow Packets/s": round(pkts / dur_s, 3),
                "Flow Bytes/s": round(bytes_len / dur_s, 3),
                "SYN Flag Count": syn,
                "ACK Flag Count": ack,
                "FIN Flag Count": fin,
                "RST Flag Count": rst,
                "Label": label,
            }
        )

    # 50 BENIGN
    for i in range(50):
        add_row(
            f"192.168.10.{10 + (i % 15)}",
            "93.184.216.34",
            49152 + i,
            rng.choice([80, 443, 53]),
            6 if i % 4 else 17,
            rng.randint(150_000, 1_500_000),
            rng.randint(4, 24),
            rng.randint(350, 4800),
            1,
            rng.randint(3, 18),
            1,
            0,
            "BENIGN",
        )

    # 20 DoS
    for i in range(20):
        add_row(
            "10.88.1.10",
            "192.168.10.5",
            30000 + i,
            80,
            6,
            rng.randint(20_000, 120_000),
            rng.randint(140, 420),
            rng.randint(9000, 32000),
            rng.randint(120, 380),
            rng.randint(0, 2),
            0,
            0,
            "DoS Hulk",
        )

    # 20 PortScan
    for i in range(20):
        add_row(
            "10.88.1.25",
            "192.168.10.5",
            41000,
            100 + i,
            6,
            rng.randint(5_000, 25_000),
            rng.randint(1, 3),
            rng.randint(60, 180),
            rng.randint(1, 2),
            0,
            0,
            1,
            "PortScan",
        )

    # 15 Brute Force
    for i in range(15):
        add_row(
            "10.88.1.40",
            "192.168.10.5",
            45000 + i,
            22,
            6,
            rng.randint(100_000, 600_000),
            rng.randint(18, 35),
            rng.randint(1400, 3200),
            2,
            rng.randint(5, 10),
            1,
            rng.randint(3, 8),
            "SSH-Patator",
        )

    # 15 Web Attack
    for i in range(15):
        add_row(
            "10.88.1.55",
            "192.168.10.5",
            51000 + i,
            8080,
            6,
            rng.randint(40_000, 180_000),
            rng.randint(25, 65),
            rng.randint(15000, 42000),
            2,
            rng.randint(12, 30),
            1,
            0,
            "Web Attack - Sql Injection",
        )

    out_path = SAMPLES_DIR / "lab_cic_ids2017_sample.csv"
    pd.DataFrame(rows).to_csv(out_path, index=False)
    return out_path


def generate_unsw_sample_csv() -> Path:
    rng = random.Random(99)
    rows = []
    for i in range(40):
        rows.append(
            {
                "srcip": f"172.16.0.{10 + (i % 10)}",
                "dstip": "192.168.20.15",
                "sport": 50000 + i,
                "dsport": rng.choice([80, 443, 53]),
                "proto": "tcp",
                "dur": round(rng.uniform(0.1, 1.8), 3),
                "spkts": rng.randint(4, 20),
                "sbytes": rng.randint(400, 3600),
                "rate": round(rng.uniform(4.0, 25.0), 2),
                "attack_cat": "Normal",
                "label": 0,
            }
        )
    for i in range(20):
        rows.append(
            {
                "srcip": "10.77.0.99",
                "dstip": "192.168.20.15",
                "sport": 38000 + i,
                "dsport": 80,
                "proto": "tcp",
                "dur": 0.15,
                "spkts": rng.randint(150, 350),
                "sbytes": rng.randint(18000, 45000),
                "rate": round(rng.uniform(250.0, 950.0), 2),
                "attack_cat": "DoS",
                "label": 1,
            }
        )
    for i in range(20):
        rows.append(
            {
                "srcip": "10.77.0.88",
                "dstip": "192.168.20.15",
                "sport": 42000,
                "dsport": 1000 + i,
                "proto": "tcp",
                "dur": 0.02,
                "spkts": 2,
                "sbytes": 120,
                "rate": 60.0,
                "attack_cat": "Reconnaissance",
                "label": 1,
            }
        )
    out_path = SAMPLES_DIR / "lab_unsw_nb15_sample.csv"
    pd.DataFrame(rows).to_csv(out_path, index=False)
    return out_path


def generate_suricata_sample() -> Path:
    import json

    alerts = [
        {
            "timestamp": "2026-12-02T12:00:10.000000+0000",
            "event_type": "alert",
            "src_ip": "10.99.0.50",
            "src_port": 44100,
            "dest_ip": "192.168.10.10",
            "dest_port": 22,
            "proto": "TCP",
            "alert": {
                "signature": "ET SCAN Potential SSH Scan",
                "signature_id": 2001219,
                "category": "Attempted Information Leak",
                "severity": 2,
            },
        },
        {
            "timestamp": "2026-12-02T12:00:25.000000+0000",
            "event_type": "alert",
            "src_ip": "10.99.0.77",
            "src_port": 55000,
            "dest_ip": "192.168.10.10",
            "dest_port": 80,
            "proto": "TCP",
            "alert": {
                "signature": "ET DOS Possible TCP SYN Flood",
                "signature_id": 2009999,
                "category": "Attempted Denial of Service",
                "severity": 1,
            },
        },
    ]
    out_path = SAMPLES_DIR / "lab_suricata_eve_sample.json"
    out_path.write_text("\n".join(json.dumps(a) for a in alerts), encoding="utf-8")
    return out_path


if __name__ == "__main__":
    p1 = generate_lab_pcap()
    p2 = generate_cic_sample_csv()
    p3 = generate_unsw_sample_csv()
    p4 = generate_suricata_sample()
    print("Generated lab samples:", p1, p2, p3, p4)
