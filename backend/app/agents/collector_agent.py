from typing import Any, Optional
from sqlalchemy.orm import Session

from app.agents.base import record_agent_log
from app.models.entities import CaptureSession, NetworkFlow, Packet


def run_collector_agent(
    db: Session,
    session_id: Optional[str] = None,
    limit: int = 500,
) -> dict[str, Any]:
    q = db.query(NetworkFlow)
    if session_id:
        q = q.filter(NetworkFlow.session_id == session_id)
    flows = q.order_by(NetworkFlow.created_at.desc()).limit(limit).all()

    pkt_q = db.query(Packet)
    if session_id:
        pkt_q = pkt_q.filter(Packet.session_id == session_id)
    pkt_count = pkt_q.count()

    session_meta = {}
    if session_id:
        sess = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
        if sess:
            session_meta = {
                "session_name": sess.name,
                "mode": sess.mode,
                "data_source": sess.data_source,
            }

    record_agent_log(
        db,
        source_agent="Traffic Collector Agent",
        target_agent="Detection Agent",
        message=f"Normalized {len(flows)} flows from {pkt_count} packets and handed off to Detection Agent",
        context=session_meta,
    )
    return {
        "flows_collected": len(flows),
        "packets_counted": pkt_count,
        "flow_ids": [f.id for f in flows],
        **session_meta,
    }
