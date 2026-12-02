from collections import Counter
from datetime import datetime, timezone
import ipaddress
from typing import Any, Optional
from sqlalchemy.orm import Session

from app.agents.base import record_agent_log
from app.models.entities import DetectionEvent, ThreatIntelligence


def _classify_ip_scope(ip_str: str) -> str:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_loopback:
            return "LOOPBACK"
        if ip_obj.is_private:
            return "PRIVATE_RFC1918"
        return "PUBLIC_ROUTABLE"
    except ValueError:
        return "UNKNOWN"


def run_threat_intel_agent(
    db: Session,
    session_id: Optional[str] = None,
) -> dict[str, Any]:
    det_q = db.query(DetectionEvent)
    if session_id:
        det_q = det_q.filter(DetectionEvent.session_id == session_id)
    detections = det_q.order_by(DetectionEvent.detected_at.desc()).limit(300).all()

    if not detections:
        return {"correlated_indicators": 0, "recurring_ips": []}

    ip_counts = Counter(d.src_ip for d in detections)
    correlated = 0
    recurring_ips: list[dict[str, Any]] = []

    for src_ip, count in ip_counts.items():
        related = [d for d in detections if d.src_ip == src_ip]
        top_cat = Counter(d.attack_category for d in related).most_common(1)[0][0]
        top_sev = related[0].severity
        avg_conf = round(sum(d.confidence for d in related) / len(related), 4)
        ip_scope = _classify_ip_scope(src_ip)

        # Also check historical occurrences across ALL sessions
        historical_total = db.query(DetectionEvent).filter(DetectionEvent.src_ip == src_ip).count()
        intel = db.query(ThreatIntelligence).filter(ThreatIntelligence.indicator == src_ip).first()

        origin = "HISTORICAL_CORRELATION" if historical_total > count else "HEURISTIC_FINDING"
        if intel and intel.is_verified:
            origin = "VERIFIED_LOCAL_INTEL"

        if not intel:
            intel = ThreatIntelligence(
                indicator=src_ip,
                indicator_type="IP",
                threat_category=top_cat,
                confidence=avg_conf,
                severity=top_sev,
                intel_origin=origin,
                is_verified=False,
                hit_count=count,
                notes=f"Observed {count} detection(s) in current window ({historical_total} total historical hits). Scope: {ip_scope}. External OSINT feeds not configured.",
                metadata_json={
                    "ip_scope": ip_scope,
                    "historical_hits": historical_total,
                    "categories": list({d.attack_category for d in related}),
                    "targeted_ports": sorted({d.dst_port for d in related if d.dst_port}),
                },
            )
            db.add(intel)
        else:
            intel.hit_count = max(intel.hit_count + count, historical_total)
            intel.last_seen_at = datetime.now(timezone.utc)
            intel.threat_category = top_cat
            intel.severity = top_sev
            intel.confidence = max(intel.confidence, avg_conf)
            if not intel.is_verified:
                intel.intel_origin = origin
            intel.metadata_json = {
                **(intel.metadata_json or {}),
                "ip_scope": ip_scope,
                "historical_hits": historical_total,
                "targeted_ports": sorted({d.dst_port for d in related if d.dst_port}),
            }

        correlated += 1
        if historical_total >= 2:
            recurring_ips.append({"ip": src_ip, "hits": historical_total, "origin": origin, "category": top_cat})

    record_agent_log(
        db,
        source_agent="Threat Intelligence Agent",
        target_agent="Defense Agent",
        message=f"Correlated {correlated} suspicious indicators locally ({len(recurring_ips)} recurring). External OSINT remains NOT CONFIGURED (zero fabricated OSINT).",
    )
    db.commit()
    return {"correlated_indicators": correlated, "recurring_ips": recurring_ips}
