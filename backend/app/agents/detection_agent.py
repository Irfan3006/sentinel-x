from typing import Any, Optional
from sqlalchemy.orm import Session

from app.agents.base import record_agent_log
from app.core.constants import SeverityLevel, TrafficLabel
from app.detection.rules_engine import evaluate_flow_heuristics
from app.detection.suricata import load_suricata_eve_alerts
from app.ml.pipeline import predict_with_model
from app.models.entities import CaptureSession, DetectionEvent, MLModel, NetworkFlow
from app.websocket.manager import ws_manager


def _flow_to_dict(flow: NetworkFlow) -> dict[str, Any]:
    return {
        "id": flow.id,
        "src_ip": flow.src_ip,
        "dst_ip": flow.dst_ip,
        "src_port": flow.src_port,
        "dst_port": flow.dst_port,
        "protocol": flow.protocol,
        "duration_sec": flow.duration_sec,
        "packet_count": flow.packet_count,
        "byte_count": flow.byte_count,
        "packets_per_sec": flow.packets_per_sec,
        "bytes_per_sec": flow.bytes_per_sec,
        "avg_packet_size": flow.avg_packet_size,
        "syn_count": flow.syn_count,
        "ack_count": flow.ack_count,
        "fin_count": flow.fin_count,
        "rst_count": flow.rst_count,
        "unique_dst_ports_by_src": flow.unique_dst_ports_by_src,
        "features_json": flow.features_json or {},
    }


def run_detection_agent(
    db: Session,
    session_id: Optional[str] = None,
    flow_ids: Optional[list[str]] = None,
) -> dict[str, Any]:
    q = db.query(NetworkFlow)
    if flow_ids:
        q = q.filter(NetworkFlow.id.in_(flow_ids))
    elif session_id:
        q = q.filter(NetworkFlow.session_id == session_id)
    else:
        q = q.order_by(NetworkFlow.created_at.desc()).limit(300)

    flows = q.all()
    if not flows:
        return {"flows_analyzed": 0, "detections_created": 0, "detection_ids": []}

    suricata_res = load_suricata_eve_alerts()
    suricata_alerts = suricata_res.get("alerts", [])

    active_model = db.query(MLModel).filter(MLModel.is_active.is_(True)).order_by(MLModel.created_at.desc()).first()
    ml_predictions: Optional[list[dict[str, Any]]] = None
    if active_model:
        try:
            ml_predictions = predict_with_model(
                active_model.artifact_path,
                [_flow_to_dict(f) for f in flows],
            )
        except Exception:
            ml_predictions = None

    existing_det_flow_ids = {
        row[0]
        for row in db.query(DetectionEvent.flow_id)
        .filter(DetectionEvent.flow_id.in_([f.id for f in flows]))
        .all()
        if row[0]
    }

    created_detections: list[DetectionEvent] = []
    benign_cnt = 0
    malicious_cnt = 0
    anomaly_cnt = 0

    for idx, flow in enumerate(flows):
        flow_dict = _flow_to_dict(flow)
        heur = evaluate_flow_heuristics(flow_dict, suricata_alerts=suricata_alerts)
        ml_pred = ml_predictions[idx] if ml_predictions and idx < len(ml_predictions) else None

        final_label = heur["predicted_label"]
        final_conf = heur["confidence"]
        final_anom = heur["anomaly_score"]
        final_sev = heur["severity"]
        source = heur["detection_source"]
        evidence = list(heur["evidence"])

        if ml_pred and active_model:
            ml_label = ml_pred["predicted_label"]
            ml_conf = ml_pred["confidence"]
            evidence.append(
                f"ML model ({active_model.algorithm} {active_model.version}) predicted {ml_label} (conf={ml_conf:.2f})"
            )
            if final_label == TrafficLabel.BENIGN.value and ml_label != TrafficLabel.BENIGN.value and ml_conf >= 0.65:
                final_label = ml_label
                final_conf = ml_conf
                final_anom = ml_pred["anomaly_score"]
                final_sev = SeverityLevel.HIGH.value if ml_conf >= 0.85 else SeverityLevel.MEDIUM.value
                source = "ML_MODEL"
            elif final_label != TrafficLabel.BENIGN.value and ml_label != TrafficLabel.BENIGN.value:
                final_conf = round(max(final_conf, ml_conf), 4)
                source = "HYBRID_ENGINE"

        is_anom = final_label != TrafficLabel.BENIGN.value
        flow.predicted_label = final_label
        flow.confidence = final_conf
        flow.anomaly_score = final_anom
        flow.severity = final_sev
        flow.is_anomaly = is_anom

        if is_anom:
            malicious_cnt += 1
            anomaly_cnt += 1
            if flow.id not in existing_det_flow_ids:
                det = DetectionEvent(
                    session_id=flow.session_id,
                    flow_id=flow.id,
                    attack_category=final_label,
                    src_ip=flow.src_ip,
                    dst_ip=flow.dst_ip,
                    src_port=flow.src_port,
                    dst_port=flow.dst_port,
                    protocol=flow.protocol,
                    confidence=final_conf,
                    severity=final_sev,
                    detection_source=source,
                    assigned_agent="Detection Agent",
                    investigation_status="OPEN",
                    summary="; ".join(evidence)[:510],
                    evidence_json={
                        "rules": evidence,
                        "ml_model": active_model.name if active_model else None,
                        "pps": flow.packets_per_sec,
                        "bps": flow.bytes_per_sec,
                        "unique_dst_ports": flow.unique_dst_ports_by_src,
                    },
                    data_source=flow.data_source,
                )
                db.add(det)
                created_detections.append(det)
        else:
            benign_cnt += 1

    if session_id:
        sess = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
        if sess:
            sess_flows = db.query(NetworkFlow).filter(NetworkFlow.session_id == session_id).all()
            sess.total_flows = len(sess_flows)
            sess.benign_count = sum(1 for f in sess_flows if f.predicted_label == TrafficLabel.BENIGN.value)
            sess.malicious_count = sum(1 for f in sess_flows if f.predicted_label != TrafficLabel.BENIGN.value)
            sess.anomaly_count = sum(1 for f in sess_flows if f.is_anomaly)

    db.flush()
    for det in created_detections[:10]:
        ws_manager.broadcast_from_thread(
            "detection_alert",
            {
                "id": det.id,
                "attack_category": det.attack_category,
                "src_ip": det.src_ip,
                "dst_ip": det.dst_ip,
                "severity": det.severity,
                "confidence": det.confidence,
                "summary": det.summary,
            },
        )

    record_agent_log(
        db,
        source_agent="Detection Agent",
        target_agent="Labeling Agent",
        message=f"Analyzed {len(flows)} flows: {malicious_cnt} malicious, {benign_cnt} benign, {len(created_detections)} new detection events",
    )
    db.commit()

    return {
        "flows_analyzed": len(flows),
        "benign_count": benign_cnt,
        "malicious_count": malicious_cnt,
        "anomaly_count": anomaly_cnt,
        "detections_created": len(created_detections),
        "detection_ids": [d.id for d in created_detections],
    }
