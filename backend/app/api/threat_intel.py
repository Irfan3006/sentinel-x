from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.constants import RoleName
from app.core.security import get_current_user, require_roles
from app.database.session import get_db
from app.models.entities import ThreatIntelligence, User

router = APIRouter(prefix="/api/threat-intel", tags=["Threat Intelligence"])


class CreateIntelRequest(BaseModel):
    indicator: str
    indicator_type: str = "IP"
    threat_category: str = "UNKNOWN"
    severity: str = "HIGH"
    confidence: float = 0.9
    is_verified: bool = True
    notes: str = ""


@router.get("")
def list_threat_intel(
    origin: Optional[str] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = db.query(ThreatIntelligence)
    if origin:
        q = q.filter(ThreatIntelligence.intel_origin == origin)
    items = q.order_by(ThreatIntelligence.hit_count.desc(), ThreatIntelligence.last_seen_at.desc()).limit(200).all()
    return [
        {
            "id": i.id,
            "indicator": i.indicator,
            "indicator_type": i.indicator_type,
            "threat_category": i.threat_category,
            "confidence": i.confidence,
            "severity": i.severity,
            "intel_origin": i.intel_origin,
            "is_verified": i.is_verified,
            "hit_count": i.hit_count,
            "first_seen_at": i.first_seen_at,
            "last_seen_at": i.last_seen_at,
            "notes": i.notes,
            "metadata_json": i.metadata_json,
        }
        for i in items
    ]


@router.post("")
def create_threat_intel(
    payload: CreateIntelRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    origin = "VERIFIED_LOCAL_INTEL" if payload.is_verified else "HEURISTIC_FINDING"
    rec = ThreatIntelligence(
        indicator=payload.indicator.strip(),
        indicator_type=payload.indicator_type.upper(),
        threat_category=payload.threat_category.upper(),
        severity=payload.severity.upper(),
        confidence=payload.confidence,
        intel_origin=origin,
        is_verified=payload.is_verified,
        notes=payload.notes,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return {"id": rec.id, "indicator": rec.indicator, "intel_origin": rec.intel_origin}


@router.delete("/{intel_id}")
def delete_threat_intel(
    intel_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleName.ADMIN.value)),
):
    rec = db.query(ThreatIntelligence).filter(ThreatIntelligence.id == intel_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Threat intel record not found")
    db.delete(rec)
    db.commit()
    return {"deleted": True}
