from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.constants import FirewallActionType, RoleName
from app.core.security import get_current_user, require_roles
from app.database.session import get_db
from app.firewall.service import (
    approve_and_execute_rule,
    create_defense_proposal,
    emergency_rollback_all,
    expire_stale_rules,
    reject_rule,
    unblock_or_rollback_rule,
)
from app.models.entities import DefenseAction, FirewallRule, User

router = APIRouter(prefix="/api/defense", tags=["Defense Center"])


class CreateProposalRequest(BaseModel):
    target_ip: str
    reason: str
    severity: str = "HIGH"
    action_type: str = FirewallActionType.BLOCK_IP.value
    target_port: Optional[int] = Field(default=None, ge=1, le=65535)
    protocol: str = "ANY"
    ttl_minutes: Optional[int] = Field(default=60, ge=1, le=43200)
    detection_event_id: Optional[str] = None


class RuleDecisionRequest(BaseModel):
    rule_id: str
    force_live: bool = False


@router.get("/rules")
def list_firewall_rules(
    status: Optional[str] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    expire_stale_rules(db)
    q = db.query(FirewallRule)
    if status:
        q = q.filter(FirewallRule.status == status.upper())
    rules = q.order_by(FirewallRule.created_at.desc()).limit(200).all()
    return [
        {
            "id": r.id,
            "target_ip": r.target_ip,
            "target_port": r.target_port,
            "protocol": r.protocol,
            "action_type": r.action_type,
            "backend_driver": r.backend_driver,
            "is_dry_run": r.is_dry_run,
            "status": r.status,
            "severity": r.severity,
            "reason": r.reason,
            "proposed_by_agent": r.proposed_by_agent,
            "approved_at": r.approved_at,
            "applied_at": r.applied_at,
            "expires_at": r.expires_at,
            "command_preview": r.command_preview,
            "verification_status": r.verification_status,
            "created_at": r.created_at,
        }
        for r in rules
    ]


@router.get("/actions")
def list_defense_actions(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    actions = db.query(DefenseAction).order_by(DefenseAction.executed_at.desc()).limit(200).all()
    return [
        {
            "id": a.id,
            "rule_id": a.rule_id,
            "action_type": a.action_type,
            "target_ip": a.target_ip,
            "backend_driver": a.backend_driver,
            "is_dry_run": a.is_dry_run,
            "execution_status": a.execution_status,
            "command_executed": a.command_executed,
            "output_message": a.output_message,
            "executed_at": a.executed_at,
        }
        for a in actions
    ]


@router.post("/proposals")
def create_proposal(
    payload: CreateProposalRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    try:
        rule = create_defense_proposal(
            db,
            target_ip=payload.target_ip,
            reason=payload.reason,
            severity=payload.severity.upper(),
            action_type=payload.action_type.upper(),
            target_port=payload.target_port,
            protocol=payload.protocol.upper(),
            ttl_minutes=payload.ttl_minutes,
            detection_event_id=payload.detection_event_id,
            proposed_by_agent=f"Analyst ({current_user.username})",
        )
        return {"id": rule.id, "target_ip": rule.target_ip, "status": rule.status, "command_preview": rule.command_preview}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/approve")
def approve_rule(
    payload: RuleDecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value)),
):
    try:
        rule = approve_and_execute_rule(
            db=db,
            rule_id=payload.rule_id,
            admin_user_id=current_user.id,
            admin_username=current_user.username,
            force_live=payload.force_live,
        )
        return {
            "id": rule.id,
            "target_ip": rule.target_ip,
            "status": rule.status,
            "is_dry_run": rule.is_dry_run,
            "verification_status": rule.verification_status,
            "command_preview": rule.command_preview,
        }
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/reject")
def reject_defense_rule(
    payload: RuleDecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value)),
):
    try:
        rule = reject_rule(db, payload.rule_id, current_user.id, current_user.username)
        return {"id": rule.id, "status": rule.status}
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/unblock")
def unblock_rule(
    payload: RuleDecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value)),
):
    try:
        rule = unblock_or_rollback_rule(db, payload.rule_id, current_user.id, current_user.username)
        return {"id": rule.id, "status": rule.status, "verification_status": rule.verification_status}
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/rollback")
def emergency_rollback(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value)),
):
    rolled = emergency_rollback_all(db, current_user.id, current_user.username)
    return {"rolled_back_count": rolled, "status": "ROLLED_BACK"}
