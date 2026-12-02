from datetime import datetime, timezone
from typing import Any, Optional
from sqlalchemy.orm import Session

from app.agents.base import record_agent_log
from app.core.constants import LabelingStatus, TrafficLabel
from app.models.entities import LabelingTask, NetworkFlow


def _build_label_explanation(flow: NetworkFlow) -> str:
    if flow.predicted_label == TrafficLabel.PORT_SCAN.value:
        return f"Classified as PORT_SCAN because {flow.src_ip} contacted {flow.unique_dst_ports_by_src} destination ports (SYN={flow.syn_count}, RST={flow.rst_count})."
    if flow.predicted_label in {TrafficLabel.DOS.value, TrafficLabel.DDOS.value}:
        return f"Classified as {flow.predicted_label} due to elevated traffic rate ({flow.packets_per_sec:.1f} pkt/s, {flow.packet_count} packets)."
    if flow.predicted_label == TrafficLabel.BRUTE_FORCE.value:
        return f"Classified as BRUTE_FORCE based on repeated connection activity to sensitive port {flow.dst_port}."
    if flow.predicted_label == TrafficLabel.WEB_ATTACK.value:
        return f"Classified as WEB_ATTACK due to anomalous HTTP/HTTPS request behavior on port {flow.dst_port}."
    if flow.predicted_label == TrafficLabel.BOTNET.value:
        return f"Classified as BOTNET due to C2-associated port/DNS indicator on port {flow.dst_port}."
    if flow.predicted_label == TrafficLabel.UNKNOWN.value:
        return "Flagged as UNKNOWN anomaly requiring human-in-the-loop analyst inspection."
    return "Classified as BENIGN based on normal flow volume, port diversity, and flag balance."


def run_labeling_agent(
    db: Session,
    session_id: Optional[str] = None,
    flow_ids: Optional[list[str]] = None,
    max_tasks: int = 100,
) -> dict[str, Any]:
    q = db.query(NetworkFlow)
    if flow_ids:
        q = q.filter(NetworkFlow.id.in_(flow_ids))
    elif session_id:
        q = q.filter(NetworkFlow.session_id == session_id)
    else:
        q = q.order_by(NetworkFlow.created_at.desc())

    flows = q.limit(max_tasks).all()
    if not flows:
        return {"tasks_created": 0, "needs_review_count": 0}

    existing_flow_ids = {
        r[0]
        for r in db.query(LabelingTask.flow_id)
        .filter(LabelingTask.flow_id.in_([f.id for f in flows]))
        .all()
        if r[0]
    }

    created = 0
    needs_review = 0
    for flow in flows:
        if flow.id in existing_flow_ids:
            continue

        # Anomalies or uncertain predictions go to NEEDS_REVIEW; high-confidence benign go to COMPLETED/PENDING
        if flow.is_anomaly or flow.confidence < 0.75 or flow.predicted_label == TrafficLabel.UNKNOWN.value:
            review_status = LabelingStatus.NEEDS_REVIEW.value
            needs_review += 1
        else:
            review_status = LabelingStatus.PENDING.value

        task = LabelingTask(
            flow_id=flow.id,
            session_id=flow.session_id,
            features_snapshot={
                "src_ip": flow.src_ip,
                "dst_ip": flow.dst_ip,
                "src_port": flow.src_port,
                "dst_port": flow.dst_port,
                "protocol": flow.protocol,
                "packet_count": flow.packet_count,
                "byte_count": flow.byte_count,
                "packets_per_sec": flow.packets_per_sec,
                "syn_count": flow.syn_count,
                "rst_count": flow.rst_count,
                "unique_dst_ports_by_src": flow.unique_dst_ports_by_src,
            },
            predicted_label=flow.predicted_label,
            confidence_score=flow.confidence,
            explanation=_build_label_explanation(flow),
            assigned_agent="Labeling Agent",
            review_status=review_status,
            history_json=[
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "actor": "Labeling Agent",
                    "action": "AUTO_LABELED",
                    "predicted_label": flow.predicted_label,
                    "confidence": flow.confidence,
                }
            ],
        )
        db.add(task)
        created += 1

    record_agent_log(
        db,
        source_agent="Labeling Agent",
        target_agent="Threat Intelligence Agent",
        message=f"Created {created} labeling tasks ({needs_review} marked NEEDS_REVIEW) while keeping predicted labels separate from ground truth",
    )
    db.commit()
    return {"tasks_created": created, "needs_review_count": needs_review}
