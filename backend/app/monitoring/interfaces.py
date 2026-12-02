import socket
from typing import Any
import psutil
from sqlalchemy.orm import Session

from app.models.entities import NetworkInterface


def discover_system_interfaces() -> list[dict[str, Any]]:
    ps_addrs = psutil.net_if_addrs()
    ps_stats = psutil.net_if_stats()

    scapy_map: dict[str, dict[str, Any]] = {}
    try:
        from scapy.all import get_working_ifaces

        for iface in get_working_ifaces():
            scapy_map[iface.name] = {
                "scapy_name": iface.name,
                "description": getattr(iface, "description", iface.name) or iface.name,
                "ip": getattr(iface, "ip", None),
                "mac": getattr(iface, "mac", None),
            }
    except Exception:
        pass

    discovered: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    for name, addrs in ps_addrs.items():
        seen_names.add(name)
        ipv4 = None
        mac = None
        for addr in addrs:
            if addr.family == socket.AF_INET:
                ipv4 = addr.address
            elif getattr(psutil, "AF_LINK", None) and addr.family == psutil.AF_LINK:
                mac = addr.address

        stat = ps_stats.get(name)
        scapy_info = scapy_map.get(name, {})
        is_loopback = ("loopback" in name.lower()) or (ipv4 == "127.0.0.1")
        discovered.append(
            {
                "name": name,
                "display_name": scapy_info.get("description") or name,
                "description": scapy_info.get("description") or f"Host interface {name}",
                "ip_address": ipv4 or scapy_info.get("ip"),
                "mac_address": mac or scapy_info.get("mac"),
                "is_up": bool(stat.isup) if stat else True,
                "is_loopback": is_loopback,
                "speed_mbps": int(stat.speed) if stat and stat.speed else None,
                "scapy_available": name in scapy_map,
            }
        )

    for name, info in scapy_map.items():
        if name not in seen_names:
            discovered.append(
                {
                    "name": name,
                    "display_name": info["description"],
                    "description": info["description"],
                    "ip_address": info["ip"],
                    "mac_address": info["mac"],
                    "is_up": True,
                    "is_loopback": "loopback" in name.lower(),
                    "speed_mbps": None,
                    "scapy_available": True,
                }
            )

    return discovered


def sync_interfaces_to_db(db: Session) -> list[NetworkInterface]:
    discovered = discover_system_interfaces()
    records: list[NetworkInterface] = []

    for item in discovered:
        record = db.query(NetworkInterface).filter(NetworkInterface.name == item["name"]).first()
        if not record:
            record = NetworkInterface(
                name=item["name"],
                display_name=item["display_name"],
                description=item["description"],
                ip_address=item["ip_address"],
                mac_address=item["mac_address"],
                is_up=item["is_up"],
                is_loopback=item["is_loopback"],
                is_authorized=True,
                speed_mbps=item["speed_mbps"],
                metadata_json={"scapy_available": item["scapy_available"]},
            )
            db.add(record)
        else:
            record.display_name = item["display_name"]
            record.description = item["description"]
            record.ip_address = item["ip_address"]
            record.mac_address = item["mac_address"]
            record.is_up = item["is_up"]
            record.is_loopback = item["is_loopback"]
            record.speed_mbps = item["speed_mbps"]
            record.metadata_json = {"scapy_available": item["scapy_available"]}
        records.append(record)

    db.commit()
    return db.query(NetworkInterface).order_by(NetworkInterface.is_up.desc(), NetworkInterface.name.asc()).all()
