from typing import Any, Optional, TypedDict
from langgraph.graph import END, StateGraph
from sqlalchemy.orm import Session

from app.agents.base import record_agent_log, run_tracked_agent_task
from app.agents.collector_agent import run_collector_agent
from app.agents.defense_agent import run_defense_agent
from app.agents.detection_agent import run_detection_agent
from app.agents.labeling_agent import run_labeling_agent
from app.agents.reporting_agent import run_reporting_agent
from app.agents.threat_intel_agent import run_threat_intel_agent


class SwarmState(TypedDict, total=False):
    session_id: Optional[str]
    flow_ids: Optional[list[str]]
    generate_report: bool
    created_by: Optional[str]
    collector_result: dict[str, Any]
    detection_result: dict[str, Any]
    labeling_result: dict[str, Any]
    threat_intel_result: dict[str, Any]
    defense_result: dict[str, Any]
    reporting_result: dict[str, Any]


def run_swarm_pipeline(
    db: Session,
    session_id: Optional[str] = None,
    flow_ids: Optional[list[str]] = None,
    generate_report: bool = False,
    created_by: Optional[str] = None,
) -> dict[str, Any]:
    """
    Centralized LangGraph Agent Orchestrator coordinating event-driven execution
    across Traffic Collector -> Detection -> Labeling -> Threat Intel -> Defense -> Reporting.
    """

    def collector_node(state: SwarmState) -> SwarmState:
        res = run_tracked_agent_task(
            db,
            agent_name="Traffic Collector Agent",
            task_type="COLLECT_AND_NORMALIZE_FLOWS",
            fn=lambda _a, _t: run_collector_agent(db, session_id=state.get("session_id")),
            session_id=state.get("session_id"),
            input_payload={"session_id": state.get("session_id")},
        )
        return {"collector_result": res, "flow_ids": state.get("flow_ids") or res.get("flow_ids")}

    def detection_node(state: SwarmState) -> SwarmState:
        res = run_tracked_agent_task(
            db,
            agent_name="Detection Agent",
            task_type="ANALYZE_FLOWS_AND_DETECT",
            fn=lambda _a, _t: run_detection_agent(
                db,
                session_id=state.get("session_id"),
                flow_ids=state.get("flow_ids"),
            ),
            session_id=state.get("session_id"),
            input_payload={"flow_count": len(state.get("flow_ids") or [])},
        )
        return {"detection_result": res}

    def labeling_node(state: SwarmState) -> SwarmState:
        res = run_tracked_agent_task(
            db,
            agent_name="Labeling Agent",
            task_type="CLASSIFY_AND_CREATE_TASKS",
            fn=lambda _a, _t: run_labeling_agent(
                db,
                session_id=state.get("session_id"),
                flow_ids=state.get("flow_ids"),
            ),
            session_id=state.get("session_id"),
        )
        return {"labeling_result": res}

    def threat_intel_node(state: SwarmState) -> SwarmState:
        res = run_tracked_agent_task(
            db,
            agent_name="Threat Intelligence Agent",
            task_type="CORRELATE_THREAT_INDICATORS",
            fn=lambda _a, _t: run_threat_intel_agent(db, session_id=state.get("session_id")),
            session_id=state.get("session_id"),
        )
        return {"threat_intel_result": res}

    def defense_node(state: SwarmState) -> SwarmState:
        res = run_tracked_agent_task(
            db,
            agent_name="Defense Agent",
            task_type="PROPOSE_CONTROLLED_MITIGATION",
            fn=lambda _a, _t: run_defense_agent(db, session_id=state.get("session_id")),
            session_id=state.get("session_id"),
        )
        return {"defense_result": res}

    def reporting_node(state: SwarmState) -> SwarmState:
        res = run_tracked_agent_task(
            db,
            agent_name="Reporting Agent",
            task_type="AGGREGATE_AND_GENERATE_PDF",
            fn=lambda _a, _t: run_reporting_agent(
                db,
                session_id=state.get("session_id"),
                created_by=state.get("created_by"),
                generate_pdf=bool(state.get("generate_report", False)),
            ),
            session_id=state.get("session_id"),
        )
        return {"reporting_result": res}

    def route_after_labeling(state: SwarmState) -> str:
        det_res = state.get("detection_result") or {}
        if det_res.get("malicious_count", 0) > 0 or det_res.get("detections_created", 0) > 0:
            return "threat_intel"
        if state.get("generate_report"):
            return "reporting"
        return "done"

    graph = StateGraph(SwarmState)
    graph.add_node("collector", collector_node)
    graph.add_node("detection", detection_node)
    graph.add_node("labeling", labeling_node)
    graph.add_node("threat_intel", threat_intel_node)
    graph.add_node("defense", defense_node)
    graph.add_node("reporting", reporting_node)

    graph.set_entry_point("collector")
    graph.add_edge("collector", "detection")
    graph.add_edge("detection", "labeling")
    graph.add_conditional_edges(
        "labeling",
        route_after_labeling,
        {
            "threat_intel": "threat_intel",
            "reporting": "reporting",
            "done": END,
        },
    )
    graph.add_edge("threat_intel", "defense")
    graph.add_edge("defense", "reporting")
    graph.add_edge("reporting", END)

    compiled = graph.compile()
    record_agent_log(
        db,
        source_agent="Agent Orchestrator",
        message=f"Starting LangGraph Swarm pipeline for session={session_id or 'latest'}",
    )
    db.commit()

    final_state = compiled.invoke(
        {
            "session_id": session_id,
            "flow_ids": flow_ids,
            "generate_report": generate_report,
            "created_by": created_by,
        }
    )
    return dict(final_state)
