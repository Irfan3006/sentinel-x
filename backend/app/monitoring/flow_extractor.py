from collections import defaultdict
from datetime import datetime, timezone
import hashlib
from typing import Any


def _compute_flow_hash(src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: str) -> str:
    raw = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}/{protocol}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def extract_flows_from_packets(packets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not packets:
        return []

    grouped: dict[tuple[str, str, int, int, str], list[dict[str, Any]]] = defaultdict(list)
    src_dst_ports: dict[str, set[int]] = defaultdict(set)
    src_dst_ips: dict[str, set[str]] = defaultdict(set)

    for pkt in packets:
        src_ip = str(pkt["src_ip"])
        dst_ip = str(pkt["dst_ip"])
        src_port = int(pkt.get("src_port") or 0)
        dst_port = int(pkt.get("dst_port") or 0)
        protocol = str(pkt.get("protocol") or "OTHER")

        grouped[(src_ip, dst_ip, src_port, dst_port, protocol)].append(pkt)
        if dst_port:
            src_dst_ports[src_ip].add(dst_port)
        src_dst_ips[src_ip].add(dst_ip)

    # Also compute per-source flow count and per-(dest_ip, dest_port) inbound source count (for DDoS detection)
    src_flow_counts: dict[str, int] = defaultdict(int)
    dst_port_src_ips: dict[tuple[str, int], set[str]] = defaultdict(set)
    for (src_ip, dst_ip, _sp, dst_port, _proto) in grouped:
        src_flow_counts[src_ip] += 1
        dst_port_src_ips[(dst_ip, dst_port)].add(src_ip)

    flows: list[dict[str, Any]] = []
    for (src_ip, dst_ip, src_port, dst_port, protocol), pkts in grouped.items():
        timestamps = [p.get("timestamp") or datetime.now(timezone.utc) for p in pkts]
        start_time = min(timestamps)
        end_time = max(timestamps)
        duration_sec = max(0.0, (end_time - start_time).total_seconds())
        packet_count = len(pkts)
        byte_count = sum(int(p.get("length") or 0) for p in pkts)

        if packet_count == 1:
            packets_per_sec = 1.0
            bytes_per_sec = float(byte_count)
        else:
            eff_dur = max(duration_sec, 0.005)
            packets_per_sec = round(packet_count / eff_dur, 4)
            bytes_per_sec = round(byte_count / eff_dur, 4)

        syn_count = 0
        ack_count = 0
        fin_count = 0
        rst_count = 0
        dns_queries: list[str] = []
        http_snippets: list[str] = []

        for p in pkts:
            flags = str(p.get("tcp_flags") or "")
            if "S" in flags:
                syn_count += 1
            if "A" in flags:
                ack_count += 1
            if "F" in flags:
                fin_count += 1
            if "R" in flags:
                rst_count += 1
            meta = p.get("metadata_json") or {}
            if meta.get("dns_query"):
                dns_queries.append(str(meta["dns_query"]))
            if meta.get("http_snippet"):
                http_snippets.append(str(meta["http_snippet"]))

        avg_pkt_size = round(byte_count / max(packet_count, 1), 2)
        unique_ports = len(src_dst_ports[src_ip]) or 1
        unique_dst_ips = len(src_dst_ips[src_ip]) or 1
        unique_inbound_sources = len(dst_port_src_ips[(dst_ip, dst_port)]) or 1

        features = {
            "protocol": protocol,
            "src_port": src_port,
            "dst_port": dst_port,
            "duration_sec": round(duration_sec, 6),
            "packet_count": packet_count,
            "byte_count": byte_count,
            "packets_per_sec": packets_per_sec,
            "bytes_per_sec": bytes_per_sec,
            "avg_packet_size": avg_pkt_size,
            "syn_count": syn_count,
            "ack_count": ack_count,
            "fin_count": fin_count,
            "rst_count": rst_count,
            "unique_dst_ports_by_src": unique_ports,
            "unique_dst_ips_by_src": unique_dst_ips,
            "src_flow_count": src_flow_counts[src_ip],
            "unique_inbound_sources_to_dst": unique_inbound_sources,
            "syn_ratio": round(syn_count / max(packet_count, 1), 4),
            "rst_ratio": round(rst_count / max(packet_count, 1), 4),
            "dns_queries": dns_queries[:5],
            "http_snippets": http_snippets[:5],
        }

        flows.append(
            {
                "flow_hash": _compute_flow_hash(src_ip, dst_ip, src_port, dst_port, protocol),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "start_time": start_time,
                "end_time": end_time,
                "duration_sec": round(duration_sec, 6),
                "packet_count": packet_count,
                "byte_count": byte_count,
                "packets_per_sec": packets_per_sec,
                "bytes_per_sec": bytes_per_sec,
                "avg_packet_size": avg_pkt_size,
                "syn_count": syn_count,
                "ack_count": ack_count,
                "fin_count": fin_count,
                "rst_count": rst_count,
                "unique_dst_ports_by_src": unique_ports,
                "features_json": features,
            }
        )

    return flows
