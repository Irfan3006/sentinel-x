from typing import Any, Optional
from sqlalchemy.orm import Session

from app.agents.base import record_agent_log
from app.core.constants import FirewallActionType, SeverityLevel
from app.firewall.service import create_defense_proposal, expire_stale_rules
from app.models.entities import DetectionEvent


def run_defense_agent(
    db: Session,
    session_id: Optional[str] = None,
) -> dict[str, Any]:
    expired_count = expire_stale_rules(db)

    det_q = db.query(DetectionEvent).filter(
        DetectionEvent.severity.in_([SeverityLevel.HIGH.value, SeverityLevel.CRITICAL.value]),
        DetectionEvent.investigation_status == "OPEN",
    )
    if session_id:
        det_q = det_q.filter(DetectionEvent.session_id == session_id)
    detections = det_q.order_by(DetectionEvent.detected_at.desc()).limit(25).all()

    proposals_created = 0
    seen_ips: set[str] = set()
    proposal_ids: list[str] = []

    for det in detections:
        if det.src_ip in seen_ips:
            continue
        seen_ips.add(det.src_ip)

        action_type = (
            FirewallActionType.DROP_PACKET.value
            if det.attack_category in {"DOS", "DDOS"}
            else FirewallActionType.BLOCK_IP.value
        )
        rule = create_defense_proposal(
            db,
            target_ip=det.src_ip,
            reason=f"[{det.attack_category}] {det.summary[:220]}",
            severity=det.severity,
            action_type=action_type,
            target_port=det.dst_port,
            protocol=det.protocol,
            detection_event_id=det.id,
            proposed_by_agent="Defense Agent",
        )
        proposals_created += 1
        proposal_ids.append(rule.id)

    record_agent_log(
        db,
        source_agent="Defense Agent",
        target_agent="Reporting Agent",
        message=f"Evaluated {len(detections)} high/critical threats, generated {proposals_created} approval-gated mitigation proposals, expired {expired_count} stale rules.",
    )
    db.commit()
    return {
        "proposals_evaluated": proposals_created,
        "expired_rules": expired_count,
        "rule_ids": proposal_ids,
    }
