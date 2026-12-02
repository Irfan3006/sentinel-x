from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.agents.base import run_tracked_agent_task
from app.agents.collector_agent import run_collector_agent
from app.agents.defense_agent import run_defense_agent
from app.agents.detection_agent import run_detection_agent
from app.agents.labeling_agent import run_labeling_agent
from app.agents.orchestrator import run_swarm_pipeline
from app.agents.reporting_agent import run_reporting_agent
from app.agents.threat_intel_agent import run_threat_intel_agent
from app.core.constants import AgentStatus, RoleName
from app.core.security import get_current_user, require_roles
from app.database.session import get_db
from app.models.entities import AgentExecutionLog, AgentRegistry, AgentTask, User

router = APIRouter(prefix="/api/agents", tags=["AI Agent Swarm"])


class ExecuteAgentRequest(BaseModel):
    session_id: Optional[str] = None
    generate_pdf: bool = False


class SwarmRunRequest(BaseModel):
    session_id: Optional[str] = None
    generate_report: bool = False


class UpdateAgentConfigRequest(BaseModel):
    is_enabled: Optional[bool] = None
    worker_concurrency: Optional[int] = Field(default=None, ge=1, le=64)


@router.get("")
def list_agents(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    agents = db.query(AgentRegistry).order_by(AgentRegistry.name.asc()).all()
    return [
        {
            "id": a.id,
            "name": a.name,
            "agent_type": a.agent_type,
            "role": a.role,
            "description": a.description,
            "status": a.status if a.is_enabled else AgentStatus.DISABLED.value,
            "is_enabled": a.is_enabled,
            "worker_concurrency": a.worker_concurrency,
            "current_task": a.current_task,
            "last_execution_at": a.last_execution_at,
            "last_duration_ms": a.last_duration_ms,
            "last_success": a.last_success,
            "total_executions": a.total_executions,
        }
        for a in agents
    ]


@router.get("/tasks")
def list_agent_tasks(
    agent_id: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = db.query(AgentTask)
    if agent_id:
        q = q.filter(AgentTask.agent_id == agent_id)
    tasks = q.order_by(AgentTask.created_at.desc()).limit(limit).all()
    return [
        {
            "id": t.id,
            "agent_id": t.agent_id,
            "session_id": t.session_id,
            "task_type": t.task_type,
            "status": t.status,
            "duration_ms": t.duration_ms,
            "started_at": t.started_at,
            "completed_at": t.completed_at,
            "output_payload": t.output_payload,
            "error_message": t.error_message,
        }
        for t in tasks
    ]


@router.get("/logs")
def list_agent_logs(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    logs = db.query(AgentExecutionLog).order_by(AgentExecutionLog.logged_at.desc()).limit(limit).all()
    return [
        {
            "id": l.id,
            "agent_id": l.agent_id,
            "task_id": l.task_id,
            "source_agent": l.source_agent,
            "target_agent": l.target_agent,
            "level": l.level,
            "message": l.message,
            "context_json": l.context_json,
            "logged_at": l.logged_at,
        }
        for l in logs
    ]


@router.post("/swarm/run")
def execute_full_swarm(
    payload: SwarmRunRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    res = run_swarm_pipeline(
        db=db,
        session_id=payload.session_id,
        generate_report=payload.generate_report,
        created_by=current_user.id,
    )
    return {"status": "COMPLETED", "swarm_result": res}


@router.get("/{agent_id}")
def get_agent_detail(
    agent_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    a = db.query(AgentRegistry).filter(AgentRegistry.id == agent_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="Agent not found")
    return {
        "id": a.id,
        "name": a.name,
        "agent_type": a.agent_type,
        "role": a.role,
        "description": a.description,
        "status": a.status if a.is_enabled else AgentStatus.DISABLED.value,
        "is_enabled": a.is_enabled,
        "worker_concurrency": a.worker_concurrency,
        "current_task": a.current_task,
        "last_execution_at": a.last_execution_at,
        "last_duration_ms": a.last_duration_ms,
        "last_success": a.last_success,
        "total_executions": a.total_executions,
    }


@router.patch("/{agent_id}")
def update_agent_config(
    agent_id: str,
    payload: UpdateAgentConfigRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleName.ADMIN.value)),
):
    a = db.query(AgentRegistry).filter(AgentRegistry.id == agent_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="Agent not found")
    if payload.is_enabled is not None:
        a.is_enabled = payload.is_enabled
        a.status = AgentStatus.IDLE.value if payload.is_enabled else AgentStatus.DISABLED.value
    if payload.worker_concurrency is not None:
        a.worker_concurrency = payload.worker_concurrency
    db.commit()
    db.refresh(a)
    return {"id": a.id, "is_enabled": a.is_enabled, "worker_concurrency": a.worker_concurrency, "status": a.status}


@router.post("/{agent_id}/execute")
def execute_single_agent(
    agent_id: str,
    payload: ExecuteAgentRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    a = db.query(AgentRegistry).filter(AgentRegistry.id == agent_id).first()
    if not a:
        raise HTTPException(status_code=404, detail="Agent not found")

    dispatch = {
        "collector": ("MANUAL_COLLECT_FLOWS", lambda _ag, _tk: run_collector_agent(db, session_id=payload.session_id)),
        "detection": ("MANUAL_DETECTION_RUN", lambda _ag, _tk: run_detection_agent(db, session_id=payload.session_id)),
        "labeling": ("MANUAL_LABELING_RUN", lambda _ag, _tk: run_labeling_agent(db, session_id=payload.session_id)),
        "threat_intel": ("MANUAL_THREAT_INTEL_RUN", lambda _ag, _tk: run_threat_intel_agent(db, session_id=payload.session_id)),
        "defense": ("MANUAL_DEFENSE_EVAL", lambda _ag, _tk: run_defense_agent(db, session_id=payload.session_id)),
        "reporting": (
            "MANUAL_REPORT_GEN",
            lambda _ag, _tk: run_reporting_agent(
                db,
                session_id=payload.session_id,
                created_by=current_user.id,
                generate_pdf=True,
            ),
        ),
    }

    if a.agent_type not in dispatch:
        raise HTTPException(status_code=400, detail=f"Unsupported agent type: {a.agent_type}")

    task_type, fn = dispatch[a.agent_type]
    output = run_tracked_agent_task(
        db=db,
        agent_name=a.name,
        task_type=task_type,
        fn=fn,
        session_id=payload.session_id,
        input_payload={"session_id": payload.session_id},
    )
    return {"agent": a.name, "task_type": task_type, "output": output}
