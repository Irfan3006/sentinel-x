from typing import Any, Optional
from sqlalchemy.orm import Session

from app.agents.base import record_agent_log
from app.reporting.pdf_generator import generate_incident_report


def run_reporting_agent(
    db: Session,
    session_id: Optional[str] = None,
    title: str = "SENTINEL-X Multi-Agent Incident Report",
    created_by: Optional[str] = None,
    generate_pdf: bool = True,
) -> dict[str, Any]:
    if not generate_pdf:
        return {"report_generated": False, "message": "PDF generation skipped"}

    report = generate_incident_report(
        db=db,
        title=title,
        session_id=session_id,
        created_by=created_by,
    )
    record_agent_log(
        db,
        source_agent="Reporting Agent",
        message=f"Generated PDF incident report {report.report_code} ({report.total_flows} flows, {report.malicious_count} malicious)",
        context={"report_id": report.id, "report_code": report.report_code},
    )
    db.commit()
    return {
        "report_generated": True,
        "report_id": report.id,
        "report_code": report.report_code,
        "pdf_path": report.pdf_path,
    }
