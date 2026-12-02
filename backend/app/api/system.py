from typing import Any
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.constants import RoleName
from app.core.security import get_current_user, require_roles
from app.database.session import get_db
from app.detection.suricata import load_suricata_eve_alerts
from app.models.entities import AuditLog, SystemSetting, User
from app.monitoring.capture_service import live_capture_manager
from app.services.audit import log_audit_event
from app.services.system_status import get_module_statuses

router = APIRouter(prefix="/api", tags=["System & Settings"])


class UpdateSettingRequest(BaseModel):
    key: str
    value: Any


class SuricataPathRequest(BaseModel):
    eve_json_path: str


@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    return {
        "status": "HEALTHY" if db_ok else "DEGRADED",
        "database_connected": db_ok,
        "capture": live_capture_manager.status(),
        "modules": get_module_statuses(),
    }


@router.get("/settings")
def get_settings_list(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    rows = db.query(SystemSetting).order_by(SystemSetting.category.asc(), SystemSetting.key.asc()).all()
    return [
        {
            "id": s.id,
            "key": s.key,
            "value": (s.value_json or {}).get("value"),
            "category": s.category,
            "description": s.description,
            "updated_at": s.updated_at,
        }
        for s in rows
    ]


@router.patch("/settings")
def update_setting(
    payload: UpdateSettingRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value)),
):
    setting = db.query(SystemSetting).filter(SystemSetting.key == payload.key).first()
    if not setting:
        raise HTTPException(status_code=404, detail=f"Setting '{payload.key}' not found")

    if payload.key == "firewall_backend" and payload.value not in {"simulation", "ufw", "nftables", "iptables"}:
        raise HTTPException(status_code=400, detail="firewall_backend must be simulation, ufw, nftables, or iptables")

    setting.value_json = {"value": payload.value}
    log_audit_event(
        db,
        action="SYSTEM_SETTING_UPDATED",
        resource_type="system_setting",
        resource_id=setting.id,
        user_id=current_user.id,
        username=current_user.username,
        details={"key": payload.key, "value": payload.value},
    )
    db.commit()
    db.refresh(setting)
    return {"key": setting.key, "value": setting.value_json.get("value")}


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=300),
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).all()
    return [
        {
            "id": l.id,
            "username": l.username,
            "action": l.action,
            "resource_type": l.resource_type,
            "resource_id": l.resource_id,
            "status": l.status,
            "details_json": l.details_json,
            "created_at": l.created_at,
        }
        for l in logs
    ]


@router.post("/suricata/check")
def check_suricata_eve(
    payload: SuricataPathRequest,
    _: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    return load_suricata_eve_alerts(eve_path=payload.eve_json_path)
