from datetime import datetime, timezone
import shutil
from typing import Any, Optional

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet as ScapyPacket

from app.core.config import get_settings


def _infer_app_protocol(transport_proto: str, sport: Optional[int], dport: Optional[int], pkt: ScapyPacket) -> str:
    ports = {p for p in (sport, dport) if p is not None}
    if pkt.haslayer(DNS) or 53 in ports:
        return "DNS"
    if 443 in ports or 8443 in ports:
        return "HTTPS"
    if 80 in ports or 8080 in ports or 8000 in ports:
        return "HTTP"
    return transport_proto


def _extract_tcp_flags(tcp_layer: TCP) -> str:
    flags_str = str(tcp_layer.flags)
    return flags_str


def parse_scapy_packet(pkt: ScapyPacket, packet_number: int = 0) -> Optional[dict[str, Any]]:
    settings = get_settings()

    src_ip = None
    dst_ip = None
    ttl = None
    transport_proto = "OTHER"
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: Optional[str] = None
    extra_meta: dict[str, Any] = {}

    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        ttl = int(ip_layer.ttl)
    elif pkt.haslayer(IPv6):
        ip6_layer = pkt[IPv6]
        src_ip = str(ip6_layer.src)
        dst_ip = str(ip6_layer.dst)
        ttl = int(ip6_layer.hlim)
    else:
        return None

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = _extract_tcp_flags(tcp)
        transport_proto = "TCP"
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        transport_proto = "UDP"
    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        transport_proto = "ICMP"
        extra_meta["icmp_type"] = int(icmp.type)
        extra_meta["icmp_code"] = int(icmp.code)

    protocol = _infer_app_protocol(transport_proto, src_port, dst_port, pkt)

    if pkt.haslayer(DNS):
        dns = pkt[DNS]
        if getattr(dns, "qd", None) and getattr(dns.qd, "qname", None):
            try:
                extra_meta["dns_query"] = dns.qd.qname.decode("utf-8", errors="ignore").rstrip(".")
            except Exception:
                pass

    # Privacy-safe: never store packet payload unless explicitly opted-in via settings
    if settings.CAPTURE_PAYLOAD_ENABLED and pkt.haslayer(TCP):
        raw_bytes = bytes(pkt[TCP].payload)
        if raw_bytes:
            snippet = raw_bytes[:128].decode("utf-8", errors="ignore")
            if snippet.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "HTTP/")):
                extra_meta["http_snippet"] = snippet.splitlines()[0][:120]

    pkt_time = getattr(pkt, "time", None)
    try:
        ts = datetime.fromtimestamp(float(pkt_time), tz=timezone.utc) if pkt_time else datetime.now(timezone.utc)
    except Exception:
        ts = datetime.now(timezone.utc)

    length = len(pkt)
    info_parts = [protocol]
    if src_port is not None and dst_port is not None:
        info_parts.append(f"{src_port} -> {dst_port}")
    if tcp_flags:
        info_parts.append(f"[{tcp_flags}]")
    if "dns_query" in extra_meta:
        info_parts.append(f"q={extra_meta['dns_query']}")

    return {
        "packet_number": packet_number,
        "timestamp": ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "length": length,
        "ttl": ttl,
        "tcp_flags": tcp_flags,
        "info_summary": " ".join(info_parts)[:255],
        "metadata_json": extra_meta,
    }


def is_pyshark_available() -> bool:
    return shutil.which("tshark") is not None
