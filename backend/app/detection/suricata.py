import json
from pathlib import Path
from typing import Any, Optional

from app.core.config import get_settings
from app.core.constants import ModuleStatus


def load_suricata_eve_alerts(eve_path: Optional[str] = None, limit: int = 500) -> dict[str, Any]:
    settings = get_settings()
    target_path = eve_path or settings.SURICATA_EVE_LOG_PATH
    if not target_path:
        return {
            "status": ModuleStatus.NOT_CONFIGURED.value,
            "alerts": [],
            "message": "SURICATA_EVE_LOG_PATH is not configured.",
        }

    path_obj = Path(target_path)
    if not path_obj.is_file():
        return {
            "status": ModuleStatus.NOT_CONFIGURED.value,
            "alerts": [],
            "message": f"Suricata eve.json file not found at {target_path}",
        }

    alerts: list[dict[str, Any]] = []
    try:
        with path_obj.open("r", encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()[-limit:]
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                evt = json.loads(line)
            except json.JSONDecodeError:
                continue
            if evt.get("event_type") == "alert":
                alert_block = evt.get("alert", {})
                alerts.append(
                    {
                        "timestamp": evt.get("timestamp"),
                        "src_ip": evt.get("src_ip"),
                        "dst_ip": evt.get("dest_ip"),
                        "src_port": evt.get("src_port"),
                        "dst_port": evt.get("dest_port"),
                        "proto": evt.get("proto"),
                        "signature": alert_block.get("signature", "Suricata Alert"),
                        "signature_id": alert_block.get("signature_id"),
                        "category": alert_block.get("category", "Unknown"),
                        "severity": alert_block.get("severity", 2),
                    }
                )
        return {
            "status": ModuleStatus.REAL_IMPLEMENTATION.value,
            "alerts": alerts,
            "message": f"Loaded {len(alerts)} Suricata alerts from {path_obj.name}",
        }
    except Exception as exc:
        return {
            "status": ModuleStatus.ERROR.value,
            "alerts": [],
            "message": f"Failed reading Suricata eve.json: {exc}",
        }


def map_suricata_category_to_label(category: str, signature: str) -> str:
    text = f"{category} {signature}".lower()
    if "scan" in text or "recon" in text:
        return "PORT_SCAN"
    if "ddos" in text:
        return "DDOS"
    if "dos" in text or "flood" in text:
        return "DOS"
    if "brute" in text or "ssh" in text or "login" in text:
        return "BRUTE_FORCE"
    if "botnet" in text or "c2" in text or "trojan" in text or "cnc" in text:
        return "BOTNET"
    if "web" in text or "sql" in text or "xss" in text or "http" in text:
        return "WEB_ATTACK"
    return "UNKNOWN"


def correlate_flow_with_suricata(
    flow: dict[str, Any],
    alerts: list[dict[str, Any]],
) -> Optional[dict[str, Any]]:
    src_ip = flow.get("src_ip")
    dst_ip = flow.get("dst_ip")
    dst_port = flow.get("dst_port")
    for alert in alerts:
        if alert.get("src_ip") == src_ip and alert.get("dst_ip") == dst_ip:
            if not alert.get("dst_port") or alert.get("dst_port") == dst_port:
                return alert
    return None
