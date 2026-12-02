from datetime import datetime, timezone
import time
from typing import Any, Callable, Optional
from sqlalchemy.orm import Session

from app.core.constants import AgentStatus
from app.models.entities import AgentExecutionLog, AgentRegistry, AgentTask
from app.websocket.manager import ws_manager


def record_agent_log(
    db: Session,
    source_agent: str,
    message: str,
    level: str = "INFO",
    target_agent: Optional[str] = None,
    agent_id: Optional[str] = None,
    task_id: Optional[str] = None,
    context: Optional[dict[str, Any]] = None,
) -> AgentExecutionLog:
    entry = AgentExecutionLog(
        agent_id=agent_id,
        task_id=task_id,
        source_agent=source_agent,
        target_agent=target_agent,
        level=level,
        message=message,
        context_json=context or {},
    )
    db.add(entry)
    db.flush()
    return entry


def run_tracked_agent_task(
    db: Session,
    agent_name: str,
    task_type: str,
    fn: Callable[[AgentRegistry, AgentTask], dict[str, Any]],
    session_id: Optional[str] = None,
    input_payload: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    agent = db.query(AgentRegistry).filter(AgentRegistry.name == agent_name).first()
    if not agent:
        raise ValueError(f"Agent '{agent_name}' not found in registry")
    if not agent.is_enabled:
        return {"skipped": True, "reason": f"{agent_name} is DISABLED"}

    task = AgentTask(
        agent_id=agent.id,
        session_id=session_id,
        task_type=task_type,
        status=AgentStatus.RUNNING.value,
        input_payload=input_payload or {},
        started_at=datetime.now(timezone.utc),
    )
    db.add(task)
    agent.status = AgentStatus.RUNNING.value
    agent.current_task = task_type
    db.commit()
    db.refresh(task)

    ws_manager.broadcast_from_thread(
        "agent_update",
        {"agent_id": agent.id, "name": agent.name, "status": agent.status, "current_task": task_type},
    )

    t0 = time.perf_counter()
    try:
        output = fn(agent, task)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        task.status = AgentStatus.COMPLETED.value
        task.output_payload = output
        task.completed_at = datetime.now(timezone.utc)
        task.duration_ms = elapsed_ms

        agent.status = AgentStatus.COMPLETED.value
        agent.current_task = None
        agent.last_execution_at = datetime.now(timezone.utc)
        agent.last_duration_ms = elapsed_ms
        agent.last_success = True
        agent.total_executions += 1

        record_agent_log(
            db,
            source_agent=agent.name,
            agent_id=agent.id,
            task_id=task.id,
            level="INFO",
            message=f"Completed {task_type} in {elapsed_ms} ms",
            context=output,
        )
        db.commit()

        ws_manager.broadcast_from_thread(
            "agent_update",
            {
                "agent_id": agent.id,
                "name": agent.name,
                "status": agent.status,
                "last_duration_ms": elapsed_ms,
                "last_success": True,
            },
        )
        return output
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        task.status = AgentStatus.FAILED.value
        task.error_message = str(exc)
        task.completed_at = datetime.now(timezone.utc)
        task.duration_ms = elapsed_ms

        agent.status = AgentStatus.FAILED.value
        agent.current_task = None
        agent.last_execution_at = datetime.now(timezone.utc)
        agent.last_duration_ms = elapsed_ms
        agent.last_success = False
        agent.total_executions += 1

        record_agent_log(
            db,
            source_agent=agent.name,
            agent_id=agent.id,
            task_id=task.id,
            level="ERROR",
            message=f"Failed {task_type}: {exc}",
        )
        db.commit()
        raise
