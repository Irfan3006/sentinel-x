from collections import Counter
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.constants import FirewallRuleStatus, RoleName, TrafficLabel
from app.core.security import get_current_user, require_roles
from app.database.session import get_db
from app.models.entities import (
    AgentRegistry,
    CaptureSession,
    DetectionEvent,
    FirewallRule,
    NetworkFlow,
    Packet,
    User,
)
from app.monitoring.capture_service import live_capture_manager
from app.monitoring.interfaces import sync_interfaces_to_db
from app.services.audit import log_audit_event
from app.services.system_status import get_module_statuses

router = APIRouter(prefix="/api/monitoring", tags=["Network Monitoring"])


class StartCaptureRequest(BaseModel):
    interface_name: str
    bpf_filter: Optional[str] = None
    session_name: Optional[str] = None


@router.get("/interfaces")
def list_interfaces(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    interfaces = sync_interfaces_to_db(db)
    return [
        {
            "id": i.id,
            "name": i.name,
            "display_name": i.display_name,
            "description": i.description,
            "ip_address": i.ip_address,
            "mac_address": i.mac_address,
            "is_up": i.is_up,
            "is_loopback": i.is_loopback,
            "is_authorized": i.is_authorized,
            "speed_mbps": i.speed_mbps,
            "metadata_json": i.metadata_json,
        }
        for i in interfaces
    ]


@router.post("/start")
def start_capture(
    payload: StartCaptureRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    try:
        sess = live_capture_manager.start(
            interface_name=payload.interface_name,
            bpf_filter=payload.bpf_filter,
            session_name=payload.session_name,
            user_id=current_user.id,
        )
        log_audit_event(
            db,
            action="LIVE_CAPTURE_START",
            resource_type="capture_session",
            resource_id=sess.id,
            user_id=current_user.id,
            username=current_user.username,
            details={"interface": payload.interface_name, "bpf_filter": payload.bpf_filter},
            commit=True,
        )
        return {
            "session_id": sess.id,
            "name": sess.name,
            "status": sess.status,
            "interface_name": sess.interface_name,
            "data_source": sess.data_source,
        }
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed starting live capture: {exc}")


@router.post("/stop")
def stop_capture(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    sess = live_capture_manager.stop()
    if not sess:
        return {"status": "IDLE", "message": "No active live capture session was running."}
    log_audit_event(
        db,
        action="LIVE_CAPTURE_STOP",
        resource_type="capture_session",
        resource_id=sess.id,
        user_id=current_user.id,
        username=current_user.username,
        commit=True,
    )
    return {
        "session_id": sess.id,
        "status": sess.status,
        "total_packets": sess.total_packets,
        "total_flows": sess.total_flows,
    }


@router.get("/status")
def monitoring_status(_: User = Depends(get_current_user)):
    return live_capture_manager.status()


@router.get("/traffic")
def get_traffic_logs(
    session_id: Optional[str] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    severity: Optional[str] = None,
    predicted_label: Optional[str] = None,
    suspicious_only: bool = False,
    search: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = db.query(Packet)
    if session_id:
        q = q.filter(Packet.session_id == session_id)
    if src_ip:
        q = q.filter(Packet.src_ip == src_ip)
    if dst_ip:
        q = q.filter(Packet.dst_ip == dst_ip)
    if protocol:
        q = q.filter(Packet.protocol == protocol.upper())
    if severity:
        q = q.filter(Packet.severity == severity.upper())
    if predicted_label:
        q = q.filter(Packet.predicted_label == predicted_label.upper())
    if suspicious_only:
        q = q.filter(Packet.is_suspicious.is_(True))
    if search:
        like = f"%{search.strip()}%"
        q = q.filter(
            (Packet.src_ip.ilike(like))
            | (Packet.dst_ip.ilike(like))
            | (Packet.protocol.ilike(like))
            | (Packet.info_summary.ilike(like))
        )

    total = q.count()
    items = q.order_by(Packet.timestamp.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "items": [
            {
                "id": p.id,
                "session_id": p.session_id,
                "packet_number": p.packet_number,
                "timestamp": p.timestamp,
                "src_ip": p.src_ip,
                "dst_ip": p.dst_ip,
                "src_port": p.src_port,
                "dst_port": p.dst_port,
                "protocol": p.protocol,
                "length": p.length,
                "tcp_flags": p.tcp_flags,
                "info_summary": p.info_summary,
                "predicted_label": p.predicted_label,
                "severity": p.severity,
                "is_suspicious": p.is_suspicious,
                "data_source": p.data_source,
            }
            for p in items
        ],
    }


@router.get("/flows")
def get_network_flows(
    session_id: Optional[str] = None,
    protocol: Optional[str] = None,
    predicted_label: Optional[str] = None,
    is_anomaly: Optional[bool] = None,
    search: Optional[str] = None,
    limit: int = Query(default=150, ge=1, le=500),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = db.query(NetworkFlow)
    if session_id:
        q = q.filter(NetworkFlow.session_id == session_id)
    if protocol:
        q = q.filter(NetworkFlow.protocol == protocol.upper())
    if predicted_label:
        q = q.filter(NetworkFlow.predicted_label == predicted_label.upper())
    if is_anomaly is not None:
        q = q.filter(NetworkFlow.is_anomaly.is_(is_anomaly))
    if search:
        like = f"%{search.strip()}%"
        q = q.filter((NetworkFlow.src_ip.ilike(like)) | (NetworkFlow.dst_ip.ilike(like)))

    total = q.count()
    flows = q.order_by(NetworkFlow.created_at.desc()).limit(limit).all()
    return {
        "total": total,
        "items": [
            {
                "id": f.id,
                "session_id": f.session_id,
                "src_ip": f.src_ip,
                "dst_ip": f.dst_ip,
                "src_port": f.src_port,
                "dst_port": f.dst_port,
                "protocol": f.protocol,
                "duration_sec": f.duration_sec,
                "packet_count": f.packet_count,
                "byte_count": f.byte_count,
                "packets_per_sec": f.packets_per_sec,
                "bytes_per_sec": f.bytes_per_sec,
                "avg_packet_size": f.avg_packet_size,
                "syn_count": f.syn_count,
                "ack_count": f.ack_count,
                "rst_count": f.rst_count,
                "unique_dst_ports_by_src": f.unique_dst_ports_by_src,
                "predicted_label": f.predicted_label,
                "confidence": f.confidence,
                "anomaly_score": f.anomaly_score,
                "severity": f.severity,
                "is_anomaly": f.is_anomaly,
                "data_source": f.data_source,
                "start_time": f.start_time,
            }
            for f in flows
        ],
    }


@router.get("/overview")
def get_dashboard_overview(
    session_id: Optional[str] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    pkt_q = db.query(Packet)
    flow_q = db.query(NetworkFlow)
    det_q = db.query(DetectionEvent)
    if session_id:
        pkt_q = pkt_q.filter(Packet.session_id == session_id)
        flow_q = flow_q.filter(NetworkFlow.session_id == session_id)
        det_q = det_q.filter(DetectionEvent.session_id == session_id)

    total_packets = pkt_q.count()
    flows = flow_q.order_by(NetworkFlow.created_at.desc()).limit(3000).all()
    total_flows = flow_q.count()
    # If dataset CSV sessions have no raw packet rows, derive total packets from flow packet_count sum
    if total_packets == 0 and flows:
        total_packets = sum(f.packet_count for f in flows)

    normal_traffic = sum(1 for f in flows if f.predicted_label == TrafficLabel.BENIGN.value)
    malicious_traffic = sum(1 for f in flows if f.predicted_label != TrafficLabel.BENIGN.value)

    active_alerts = det_q.filter(DetectionEvent.investigation_status == "OPEN").count()
    blocked_ips = (
        db.query(FirewallRule)
        .filter(
            FirewallRule.status.in_([FirewallRuleStatus.APPLIED.value, FirewallRuleStatus.DRY_RUN.value])
        )
        .count()
    )
    agents = db.query(AgentRegistry).all()
    active_agents = sum(1 for a in agents if a.is_enabled)

    attack_dist = [{"name": k, "value": v} for k, v in Counter(f.predicted_label for f in flows).items()]
    proto_dist = [{"name": k, "value": v} for k, v in Counter(f.protocol for f in flows).items()]

    detections = det_q.order_by(DetectionEvent.detected_at.desc()).limit(200).all()
    sev_counts = Counter(d.severity for d in detections)
    severity_dist = [{"name": s, "value": sev_counts.get(s, 0)} for s in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]]

    # Traffic volume timeline grouped by minute/bucket from flows
    timeline_buckets: dict[str, dict[str, int]] = {}
    for f in reversed(flows[-200:]):
        ts = f.start_time or f.created_at
        bucket = ts.strftime("%H:%M:%S") if ts else "00:00:00"
        if bucket not in timeline_buckets:
            timeline_buckets[bucket] = {"time": bucket, "benign": 0, "malicious": 0, "packets": 0}
        if f.predicted_label == TrafficLabel.BENIGN.value:
            timeline_buckets[bucket]["benign"] += 1
        else:
            timeline_buckets[bucket]["malicious"] += 1
        timeline_buckets[bucket]["packets"] += f.packet_count

    recent_incidents = [
        {
            "id": d.id,
            "attack_category": d.attack_category,
            "src_ip": d.src_ip,
            "dst_ip": d.dst_ip,
            "severity": d.severity,
            "confidence": d.confidence,
            "summary": d.summary,
            "detected_at": d.detected_at,
            "data_source": d.data_source,
            "investigation_status": d.investigation_status,
        }
        for d in detections[:8]
    ]

    sessions = db.query(CaptureSession).order_by(CaptureSession.created_at.desc()).limit(10).all()

    return {
        "kpis": {
            "total_packets": total_packets,
            "total_flows": total_flows,
            "normal_traffic": normal_traffic,
            "malicious_traffic": malicious_traffic,
            "active_alerts": active_alerts,
            "blocked_ips": blocked_ips,
            "active_agents": active_agents,
            "total_agents": len(agents),
        },
        "charts": {
            "timeline": list(timeline_buckets.values())[-24:],
            "benign_vs_malicious": [
                {"name": "BENIGN", "value": normal_traffic},
                {"name": "MALICIOUS", "value": malicious_traffic},
            ],
            "attack_distribution": attack_dist,
            "protocol_distribution": proto_dist,
            "severity_distribution": severity_dist,
        },
        "recent_incidents": recent_incidents,
        "recent_sessions": [
            {
                "id": s.id,
                "name": s.name,
                "mode": s.mode,
                "data_source": s.data_source,
                "status": s.status,
                "total_packets": s.total_packets,
                "total_flows": s.total_flows,
                "malicious_count": s.malicious_count,
                "started_at": s.started_at,
            }
            for s in sessions
        ],
        "capture_status": live_capture_manager.status(),
        "module_statuses": get_module_statuses(),
    }
