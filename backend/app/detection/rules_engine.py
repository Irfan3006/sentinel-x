import re
from typing import Any, Optional

from app.core.constants import SeverityLevel, TrafficLabel
from app.detection.suricata import correlate_flow_with_suricata, map_suricata_category_to_label

AUTH_PORTS = {21, 22, 23, 389, 445, 1433, 3306, 3389, 5432, 5900}
WEB_PORTS = {80, 443, 8000, 8080, 8443}
C2_SUSPICIOUS_PORTS = {4444, 1337, 6667, 31337, 9001, 5555}
WEB_ATTACK_PATTERN = re.compile(
    r"(union\s+select|or\s+1=1|<script|\.\./\.\./|/etc/passwd|cmd=|exec\(|sqlmap|nikto)",
    re.IGNORECASE,
)


def _severity_from_label_and_confidence(label: str, confidence: float, pps: float, unique_ports: int) -> str:
    if label == TrafficLabel.BENIGN.value:
        return SeverityLevel.LOW.value
    if label in {TrafficLabel.DDOS.value, TrafficLabel.BOTNET.value} or pps >= 500 or unique_ports >= 25:
        return SeverityLevel.CRITICAL.value
    if label in {TrafficLabel.DOS.value, TrafficLabel.WEB_ATTACK.value, TrafficLabel.BRUTE_FORCE.value}:
        return SeverityLevel.HIGH.value if confidence >= 0.72 else SeverityLevel.MEDIUM.value
    if label == TrafficLabel.PORT_SCAN.value:
        return SeverityLevel.HIGH.value if unique_ports >= 10 else SeverityLevel.MEDIUM.value
    return SeverityLevel.MEDIUM.value


def evaluate_flow_heuristics(
    flow: dict[str, Any],
    suricata_alerts: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    features = flow.get("features_json") or {}
    protocol = str(flow.get("protocol", "OTHER")).upper()
    dst_port = int(flow.get("dst_port") or 0)
    packet_count = int(flow.get("packet_count") or 0)
    byte_count = int(flow.get("byte_count") or 0)
    pps = float(flow.get("packets_per_sec") or 0.0)
    bps = float(flow.get("bytes_per_sec") or 0.0)
    syn_count = int(flow.get("syn_count") or 0)
    ack_count = int(flow.get("ack_count") or 0)
    rst_count = int(flow.get("rst_count") or 0)
    unique_ports = int(flow.get("unique_dst_ports_by_src") or features.get("unique_dst_ports_by_src") or 1)
    unique_inbound = int(features.get("unique_inbound_sources_to_dst") or 1)
    src_flow_count = int(features.get("src_flow_count") or 1)
    syn_ratio = syn_count / max(packet_count, 1)

    evidence: list[str] = []
    label = TrafficLabel.BENIGN.value
    confidence = 0.85
    source = "HEURISTIC_SIGNATURE"
    anomaly_score = 0.08

    # 1. Suricata correlation if eve.json alerts are present
    if suricata_alerts:
        matched = correlate_flow_with_suricata(flow, suricata_alerts)
        if matched:
            label = map_suricata_category_to_label(
                matched.get("category", ""),
                matched.get("signature", ""),
            )
            confidence = 0.94
            anomaly_score = 0.94
            source = "SURICATA_EVE"
            evidence.append(
                f"Suricata SID {matched.get('signature_id')}: {matched.get('signature')} ({matched.get('category')})"
            )

    # 2. Port Scan detection
    if label == TrafficLabel.BENIGN.value and (
        unique_ports >= 8 or (unique_ports >= 5 and syn_ratio >= 0.7 and ack_count <= 2)
    ):
        label = TrafficLabel.PORT_SCAN.value
        confidence = min(0.97, 0.72 + (unique_ports * 0.015))
        anomaly_score = confidence
        evidence.append(
            f"Source {flow.get('src_ip')} probed {unique_ports} distinct destination ports (SYN={syn_count}, ACK={ack_count}, RST={rst_count})"
        )

    # 3. DDoS / DoS detection
    if label == TrafficLabel.BENIGN.value:
        is_syn_flood = syn_count >= 15 and ack_count <= 2 and syn_ratio >= 0.75
        is_icmp_flood = protocol == "ICMP" and (packet_count >= 25 or (packet_count >= 10 and pps >= 50))
        is_volumetric = (packet_count >= 15 and pps >= 80.0) or (packet_count >= 15 and bps >= 150000.0) or packet_count >= 120
        if is_syn_flood or is_icmp_flood or is_volumetric:
            if unique_inbound >= 3:
                label = TrafficLabel.DDOS.value
                evidence.append(
                    f"Distributed high-rate flood toward {flow.get('dst_ip')} from {unique_inbound} sources ({pps:.1f} pkt/s, {packet_count} pkts)"
                )
            else:
                label = TrafficLabel.DOS.value
                evidence.append(
                    f"High-rate traffic burst ({pps:.1f} pkt/s, {bps:.0f} B/s, pkts={packet_count}, SYN={syn_count})"
                )
            confidence = min(0.96, 0.75 + min(pps / 500.0, 0.20))
            anomaly_score = confidence

    # 4. Brute-Force indicator
    if label == TrafficLabel.BENIGN.value and dst_port in AUTH_PORTS:
        if src_flow_count >= 5 or packet_count >= 18 or (rst_count >= 3 and packet_count >= 8):
            label = TrafficLabel.BRUTE_FORCE.value
            confidence = min(0.93, 0.70 + src_flow_count * 0.03)
            anomaly_score = confidence
            evidence.append(
                f"Repeated authentication attempts toward sensitive port {dst_port} (src_flows={src_flow_count}, pkts={packet_count}, RST={rst_count})"
            )

    # 5. Web Attack indicators
    if label == TrafficLabel.BENIGN.value and (dst_port in WEB_PORTS or protocol in {"HTTP", "HTTPS"}):
        snippets = " ".join(features.get("http_snippets") or [])
        if snippets and WEB_ATTACK_PATTERN.search(snippets):
            label = TrafficLabel.WEB_ATTACK.value
            confidence = 0.91
            anomaly_score = 0.91
            evidence.append(f"Suspicious HTTP pattern detected in request snippet on port {dst_port}")
        elif src_flow_count >= 25 and packet_count >= 10 and pps >= 25:
            label = TrafficLabel.WEB_ATTACK.value
            confidence = 0.78
            anomaly_score = 0.78
            evidence.append(f"Abnormally high HTTP flow burst ({src_flow_count} flows, {pps:.1f} pkt/s) on port {dst_port}")

    # 6. Botnet / C2 indicators
    if label == TrafficLabel.BENIGN.value:
        dns_queries = features.get("dns_queries") or []
        long_dns = [q for q in dns_queries if len(q) >= 55]
        if dst_port in C2_SUSPICIOUS_PORTS or long_dns:
            label = TrafficLabel.BOTNET.value
            confidence = 0.81 if dst_port in C2_SUSPICIOUS_PORTS else 0.76
            anomaly_score = confidence
            if dst_port in C2_SUSPICIOUS_PORTS:
                evidence.append(f"Connection to known C2-associated port {dst_port}")
            if long_dns:
                evidence.append(f"Anomalously long DNS query ({len(long_dns[0])} chars) suggesting tunneling/beaconing")

    # 7. Generic statistical anomaly fallback
    if label == TrafficLabel.BENIGN.value and (byte_count >= 500000 and packet_count <= 10):
        label = TrafficLabel.UNKNOWN.value
        confidence = 0.65
        anomaly_score = 0.65
        evidence.append(f"Unusual byte-to-packet ratio ({byte_count} bytes across {packet_count} packets)")

    if not evidence:
        evidence.append("Traffic parameters within baseline thresholds")

    is_anomaly = label != TrafficLabel.BENIGN.value
    severity = _severity_from_label_and_confidence(label, confidence, pps, unique_ports)

    return {
        "predicted_label": label,
        "confidence": round(confidence, 4),
        "anomaly_score": round(anomaly_score, 4),
        "severity": severity,
        "is_anomaly": is_anomaly,
        "detection_source": source,
        "evidence": evidence,
        "explanation": "; ".join(evidence),
    }
