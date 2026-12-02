from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.constants import RoleName
from app.core.security import get_current_user, require_roles
from app.database.session import get_db
from app.models.entities import DetectionEvent, User
from app.services.audit import log_audit_event

router = APIRouter(prefix="/api/detections", tags=["Detection Center"])


class ReviewDetectionRequest(BaseModel):
    investigation_status: str  # OPEN, INVESTIGATING, CONFIRMED, FALSE_POSITIVE, RESOLVED
    notes: Optional[str] = None


@router.get("")
def list_detections(
    severity: Optional[str] = None,
    attack_category: Optional[str] = None,
    investigation_status: Optional[str] = None,
    session_id: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = db.query(DetectionEvent)
    if severity:
        q = q.filter(DetectionEvent.severity == severity.upper())
    if attack_category:
        q = q.filter(DetectionEvent.attack_category == attack_category.upper())
    if investigation_status:
        q = q.filter(DetectionEvent.investigation_status == investigation_status.upper())
    if session_id:
        q = q.filter(DetectionEvent.session_id == session_id)
    if search:
        like = f"%{search.strip()}%"
        q = q.filter(
            (DetectionEvent.src_ip.ilike(like))
            | (DetectionEvent.dst_ip.ilike(like))
            | (DetectionEvent.summary.ilike(like))
        )
    total = q.count()
    items = q.order_by(DetectionEvent.detected_at.desc()).limit(limit).all()
    return {
        "total": total,
        "items": [
            {
                "id": d.id,
                "session_id": d.session_id,
                "flow_id": d.flow_id,
                "attack_category": d.attack_category,
                "src_ip": d.src_ip,
                "dst_ip": d.dst_ip,
                "src_port": d.src_port,
                "dst_port": d.dst_port,
                "protocol": d.protocol,
                "confidence": d.confidence,
                "severity": d.severity,
                "detection_source": d.detection_source,
                "assigned_agent": d.assigned_agent,
                "investigation_status": d.investigation_status,
                "summary": d.summary,
                "evidence_json": d.evidence_json,
                "detected_at": d.detected_at,
                "data_source": d.data_source,
            }
            for d in items
        ],
    }


@router.get("/{detection_id}")
def get_detection_detail(
    detection_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    d = db.query(DetectionEvent).filter(DetectionEvent.id == detection_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Detection event not found")
    return {
        "id": d.id,
        "session_id": d.session_id,
        "flow_id": d.flow_id,
        "attack_category": d.attack_category,
        "src_ip": d.src_ip,
        "dst_ip": d.dst_ip,
        "src_port": d.src_port,
        "dst_port": d.dst_port,
        "protocol": d.protocol,
        "confidence": d.confidence,
        "severity": d.severity,
        "detection_source": d.detection_source,
        "assigned_agent": d.assigned_agent,
        "investigation_status": d.investigation_status,
        "summary": d.summary,
        "evidence_json": d.evidence_json,
        "detected_at": d.detected_at,
        "reviewed_at": d.reviewed_at,
        "data_source": d.data_source,
    }


@router.post("/{detection_id}/review")
def review_detection(
    detection_id: str,
    payload: ReviewDetectionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    allowed = {"OPEN", "INVESTIGATING", "CONFIRMED", "FALSE_POSITIVE", "RESOLVED"}
    new_status = payload.investigation_status.upper()
    if new_status not in allowed:
        raise HTTPException(status_code=400, detail=f"Status must be one of {sorted(allowed)}")

    d = db.query(DetectionEvent).filter(DetectionEvent.id == detection_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Detection event not found")

    d.investigation_status = new_status
    d.reviewed_by = current_user.id
    d.reviewed_at = datetime.now(timezone.utc)
    if payload.notes:
        d.evidence_json = {**(d.evidence_json or {}), "analyst_notes": payload.notes}

    log_audit_event(
        db,
        action="DETECTION_REVIEW",
        resource_type="detection_event",
        resource_id=d.id,
        user_id=current_user.id,
        username=current_user.username,
        details={"investigation_status": new_status},
    )
    db.commit()
    db.refresh(d)
    return {"id": d.id, "investigation_status": d.investigation_status, "reviewed_at": d.reviewed_at}
