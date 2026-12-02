from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.constants import RoleName
from app.core.security import get_current_user, require_roles
from app.database.session import get_db
from app.models.entities import GeneratedReport, User
from app.reporting.pdf_generator import generate_incident_report
from app.services.audit import log_audit_event

router = APIRouter(prefix="/api/reports", tags=["Reporting Center"])


class GenerateReportRequest(BaseModel):
    title: str = "SENTINEL-X Cybersecurity Incident Report"
    session_id: Optional[str] = None


@router.post("/generate")
def create_report(
    payload: GenerateReportRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    report = generate_incident_report(
        db=db,
        title=payload.title,
        session_id=payload.session_id,
        created_by=current_user.id,
    )
    log_audit_event(
        db,
        action="REPORT_GENERATED",
        resource_type="generated_report",
        resource_id=report.id,
        user_id=current_user.id,
        username=current_user.username,
        details={"report_code": report.report_code},
        commit=True,
    )
    return {
        "id": report.id,
        "report_code": report.report_code,
        "title": report.title,
        "traffic_source": report.traffic_source,
        "source_identifier": report.source_identifier,
        "total_packets": report.total_packets,
        "total_flows": report.total_flows,
        "benign_count": report.benign_count,
        "malicious_count": report.malicious_count,
        "anomaly_count": report.anomaly_count,
        "summary_json": report.summary_json,
        "created_at": report.created_at,
    }


@router.get("")
def list_reports(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    reports = db.query(GeneratedReport).order_by(GeneratedReport.created_at.desc()).limit(50).all()
    return [
        {
            "id": r.id,
            "report_code": r.report_code,
            "title": r.title,
            "session_id": r.session_id,
            "traffic_source": r.traffic_source,
            "source_identifier": r.source_identifier,
            "total_packets": r.total_packets,
            "total_flows": r.total_flows,
            "benign_count": r.benign_count,
            "malicious_count": r.malicious_count,
            "anomaly_count": r.anomaly_count,
            "summary_json": r.summary_json,
            "created_at": r.created_at,
        }
        for r in reports
    ]


@router.get("/{report_id}")
def get_report_detail(
    report_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    r = db.query(GeneratedReport).filter(GeneratedReport.id == report_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Report not found")
    return {
        "id": r.id,
        "report_code": r.report_code,
        "title": r.title,
        "session_id": r.session_id,
        "traffic_source": r.traffic_source,
        "source_identifier": r.source_identifier,
        "total_packets": r.total_packets,
        "total_flows": r.total_flows,
        "benign_count": r.benign_count,
        "malicious_count": r.malicious_count,
        "anomaly_count": r.anomaly_count,
        "summary_json": r.summary_json,
        "pdf_exists": Path(r.pdf_path).is_file(),
        "created_at": r.created_at,
    }


@router.get("/{report_id}/download")
def download_report_pdf(
    report_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    r = db.query(GeneratedReport).filter(GeneratedReport.id == report_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Report not found")
    pdf_file = Path(r.pdf_path)
    if not pdf_file.is_file():
        raise HTTPException(status_code=404, detail="PDF file not found on disk")
    return FileResponse(
        path=str(pdf_file),
        media_type="application/pdf",
        filename=f"{r.report_code}.pdf",
    )
