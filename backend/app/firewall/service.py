from datetime import datetime, timedelta, timezone
from typing import Optional
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.constants import FirewallActionType, FirewallRuleStatus
from app.firewall.drivers import build_firewall_command, execute_firewall_command, validate_ip_address
from app.models.entities import DefenseAction, FirewallRule, SystemSetting
from app.services.audit import log_audit_event
from app.websocket.manager import ws_manager


def _get_defense_runtime_config(db: Session) -> tuple[str, bool, bool, int]:
    settings = get_settings()
    backend = settings.FIREWALL_BACKEND
    dry_run = settings.FIREWALL_DRY_RUN
    require_approval = settings.FIREWALL_REQUIRE_APPROVAL
    default_ttl = settings.FIREWALL_DEFAULT_TTL_MINUTES

    rows = db.query(SystemSetting).filter(SystemSetting.category == "defense").all()
    for row in rows:
        val = (row.value_json or {}).get("value")
        if row.key == "firewall_backend" and isinstance(val, str):
            backend = val
        elif row.key == "firewall_dry_run" and isinstance(val, bool):
            dry_run = val
        elif row.key == "firewall_require_approval" and isinstance(val, bool):
            require_approval = val
        elif row.key == "firewall_default_ttl_minutes" and isinstance(val, int):
            default_ttl = val

    return backend, dry_run, require_approval, default_ttl


def create_defense_proposal(
    db: Session,
    target_ip: str,
    reason: str,
    severity: str = "HIGH",
    action_type: str = FirewallActionType.BLOCK_IP.value,
    target_port: Optional[int] = None,
    protocol: str = "ANY",
    ttl_minutes: Optional[int] = None,
    detection_event_id: Optional[str] = None,
    proposed_by_agent: str = "Defense Agent",
) -> FirewallRule:
    clean_ip = validate_ip_address(target_ip)
    backend, dry_run, _req_app, default_ttl = _get_defense_runtime_config(db)
    ttl = ttl_minutes or default_ttl
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=ttl)
    cmd_preview = " ".join(build_firewall_command(backend, action_type, clean_ip, target_port, protocol))

    # Avoid duplicate active pending/applied rules for the same IP + action
    existing = (
        db.query(FirewallRule)
        .filter(
            FirewallRule.target_ip == clean_ip,
            FirewallRule.action_type == action_type,
            FirewallRule.status.in_([
                FirewallRuleStatus.PENDING_APPROVAL.value,
                FirewallRuleStatus.APPLIED.value,
                FirewallRuleStatus.DRY_RUN.value,
            ]),
        )
        .first()
    )
    if existing:
        return existing

    rule = FirewallRule(
        target_ip=clean_ip,
        target_port=target_port,
        protocol=protocol,
        action_type=action_type,
        backend_driver=backend,
        is_dry_run=dry_run,
        status=FirewallRuleStatus.PENDING_APPROVAL.value,
        severity=severity,
        reason=reason,
        detection_event_id=detection_event_id,
        proposed_by_agent=proposed_by_agent,
        expires_at=expires_at,
        command_preview=cmd_preview,
        verification_status="AWAITING_ADMIN_APPROVAL",
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)

    ws_manager.broadcast_from_thread(
        "defense_update",
        {"rule_id": rule.id, "target_ip": rule.target_ip, "status": rule.status},
    )
    return rule


def approve_and_execute_rule(
    db: Session,
    rule_id: str,
    admin_user_id: str,
    admin_username: str,
    force_live: bool = False,
) -> FirewallRule:
    rule = db.query(FirewallRule).filter(FirewallRule.id == rule_id).first()
    if not rule:
        raise ValueError("Firewall rule not found")

    backend, cfg_dry_run, _req_app, _ttl = _get_defense_runtime_config(db)
    effective_dry_run = False if (force_live and backend != "simulation") else cfg_dry_run

    exec_res = execute_firewall_command(
        driver=backend,
        action=rule.action_type,
        target_ip=rule.target_ip,
        target_port=rule.target_port,
        protocol=rule.protocol,
        dry_run=effective_dry_run,
    )

    now = datetime.now(timezone.utc)
    rule.approved_by = admin_user_id
    rule.approved_at = now
    rule.applied_at = now
    rule.backend_driver = backend
    rule.is_dry_run = exec_res["is_dry_run"]
    rule.command_preview = exec_res["command"]
    rule.verification_status = exec_res["verification_status"]

    if not exec_res["success"]:
        rule.status = FirewallRuleStatus.FAILED.value
    elif exec_res["is_dry_run"]:
        rule.status = FirewallRuleStatus.DRY_RUN.value
    else:
        rule.status = FirewallRuleStatus.APPLIED.value

    action_rec = DefenseAction(
        rule_id=rule.id,
        action_type=rule.action_type,
        target_ip=rule.target_ip,
        backend_driver=backend,
        is_dry_run=exec_res["is_dry_run"],
        execution_status="SUCCESS" if exec_res["success"] else "FAILED",
        command_executed=exec_res["command"],
        output_message=exec_res["output"],
        executed_by=admin_user_id,
    )
    db.add(action_rec)
    log_audit_event(
        db,
        action="DEFENSE_RULE_APPROVE",
        resource_type="firewall_rule",
        resource_id=rule.id,
        user_id=admin_user_id,
        username=admin_username,
        status=action_rec.execution_status,
        details={"target_ip": rule.target_ip, "dry_run": rule.is_dry_run, "command": exec_res["command"]},
    )
    db.commit()
    db.refresh(rule)
    return rule


def reject_rule(db: Session, rule_id: str, admin_user_id: str, admin_username: str) -> FirewallRule:
    rule = db.query(FirewallRule).filter(FirewallRule.id == rule_id).first()
    if not rule:
        raise ValueError("Firewall rule not found")
    rule.status = FirewallRuleStatus.REJECTED.value
    rule.verification_status = "REJECTED_BY_OPERATOR"
    rule.approved_by = admin_user_id
    rule.approved_at = datetime.now(timezone.utc)
    log_audit_event(
        db,
        action="DEFENSE_RULE_REJECT",
        resource_type="firewall_rule",
        resource_id=rule.id,
        user_id=admin_user_id,
        username=admin_username,
        details={"target_ip": rule.target_ip},
    )
    db.commit()
    db.refresh(rule)
    return rule


def unblock_or_rollback_rule(
    db: Session,
    rule_id: str,
    admin_user_id: str,
    admin_username: str,
) -> FirewallRule:
    rule = db.query(FirewallRule).filter(FirewallRule.id == rule_id).first()
    if not rule:
        raise ValueError("Firewall rule not found")

    backend, cfg_dry_run, _, _ = _get_defense_runtime_config(db)
    effective_dry_run = rule.is_dry_run or cfg_dry_run or backend == "simulation"
    exec_res = execute_firewall_command(
        driver=backend,
        action=FirewallActionType.UNBLOCK_IP.value,
        target_ip=rule.target_ip,
        target_port=rule.target_port,
        protocol=rule.protocol,
        dry_run=effective_dry_run,
    )

    rule.status = FirewallRuleStatus.ROLLED_BACK.value
    rule.verification_status = f"UNBLOCKED ({exec_res['verification_status']})"

    db.add(
        DefenseAction(
            rule_id=rule.id,
            action_type=FirewallActionType.UNBLOCK_IP.value,
            target_ip=rule.target_ip,
            backend_driver=backend,
            is_dry_run=exec_res["is_dry_run"],
            execution_status="SUCCESS" if exec_res["success"] else "FAILED",
            command_executed=exec_res["command"],
            output_message=exec_res["output"],
            executed_by=admin_user_id,
        )
    )
    log_audit_event(
        db,
        action="DEFENSE_RULE_ROLLBACK",
        resource_type="firewall_rule",
        resource_id=rule.id,
        user_id=admin_user_id,
        username=admin_username,
        details={"target_ip": rule.target_ip},
    )
    db.commit()
    db.refresh(rule)
    return rule


def expire_stale_rules(db: Session) -> int:
    now = datetime.now(timezone.utc)
    active_rules = (
        db.query(FirewallRule)
        .filter(
            FirewallRule.status.in_([FirewallRuleStatus.APPLIED.value, FirewallRuleStatus.DRY_RUN.value]),
            FirewallRule.expires_at.isnot(None),
        )
        .all()
    )
    count = 0
    for rule in active_rules:
        exp = rule.expires_at
        if exp and exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp and exp <= now:
            rule.status = FirewallRuleStatus.EXPIRED.value
            rule.verification_status = "TTL_EXPIRED"
            db.add(
                DefenseAction(
                    rule_id=rule.id,
                    action_type=FirewallActionType.UNBLOCK_IP.value,
                    target_ip=rule.target_ip,
                    backend_driver=rule.backend_driver,
                    is_dry_run=rule.is_dry_run,
                    execution_status="SUCCESS",
                    command_executed="ttl-auto-expire",
                    output_message=f"Rule automatically expired after TTL for {rule.target_ip}",
                )
            )
            count += 1
    if count:
        db.commit()
    return count


def emergency_rollback_all(db: Session, admin_user_id: str, admin_username: str) -> int:
    active_rules = (
        db.query(FirewallRule)
        .filter(
            FirewallRule.status.in_([FirewallRuleStatus.APPLIED.value, FirewallRuleStatus.DRY_RUN.value])
        )
        .all()
    )
    rolled = 0
    for rule in active_rules:
        unblock_or_rollback_rule(db, rule.id, admin_user_id, admin_username)
        rolled += 1
    return rolled
