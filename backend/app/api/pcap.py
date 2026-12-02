from pathlib import Path
from typing import Optional
import uuid
import pandas as pd
from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.constants import DataSourceType, RoleName
from app.core.security import get_current_user, require_roles
from app.database.session import get_db
from app.models.entities import CaptureSession, DetectionEvent, NetworkFlow, User
from app.monitoring.pcap_dataset import (
    DATASET_PRESETS,
    analyze_pcap_file_task,
    detect_csv_preset,
    ingest_csv_dataset,
)
from app.services.audit import log_audit_event

pcap_router = APIRouter(prefix="/api/pcap", tags=["PCAP Analyzer"])
dataset_router = APIRouter(prefix="/api/datasets", tags=["Dataset Analyzer"])


class AnalyzePcapRequest(BaseModel):
    session_id: str


class AnalyzeDatasetRequest(BaseModel):
    session_id: str
    preset: str = "auto"
    column_mapping: Optional[dict[str, str]] = None
    max_rows: int = 5000


class LoadSampleRequest(BaseModel):
    sample_filename: str


def _sanitize_filename(name: str) -> str:
    return "".join(ch for ch in Path(name).name if ch.isalnum() or ch in "._-") or "upload.bin"


@pcap_router.post("/upload")
async def upload_pcap(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    settings = get_settings()
    orig_name = _sanitize_filename(file.filename or "capture.pcap")
    ext = Path(orig_name).suffix.lower()
    if ext not in {".pcap", ".pcapng", ".cap"}:
        raise HTTPException(status_code=400, detail="Only .pcap, .pcapng, or .cap files are supported")

    raw = await file.read()
    max_bytes = settings.MAX_UPLOAD_MB * 1024 * 1024
    if len(raw) == 0:
        raise HTTPException(status_code=400, detail="Uploaded PCAP file is empty")
    if len(raw) > max_bytes:
        raise HTTPException(status_code=413, detail=f"File exceeds MAX_UPLOAD_MB ({settings.MAX_UPLOAD_MB} MB)")

    stored_name = f"{uuid.uuid4().hex}_{orig_name}"
    dest = settings.captures_path / stored_name
    dest.write_bytes(raw)

    session = CaptureSession(
        name=f"PCAP: {orig_name}",
        mode="PCAP_FILE",
        data_source=DataSourceType.PCAP_FILE.value,
        source_filename=orig_name,
        status="UPLOADED",
        progress_pct=0.0,
        created_by=current_user.id,
        metadata_json={"stored_path": str(dest), "size_bytes": len(raw)},
    )
    db.add(session)
    log_audit_event(
        db,
        action="PCAP_UPLOAD",
        resource_type="capture_session",
        resource_id=session.id,
        user_id=current_user.id,
        username=current_user.username,
        details={"filename": orig_name, "size_bytes": len(raw)},
    )
    db.commit()
    db.refresh(session)

    return {
        "session_id": session.id,
        "filename": orig_name,
        "size_bytes": len(raw),
        "status": session.status,
    }


@pcap_router.post("/analyze")
def analyze_pcap(
    payload: AnalyzePcapRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    sess = db.query(CaptureSession).filter(CaptureSession.id == payload.session_id).first()
    if not sess:
        raise HTTPException(status_code=404, detail="PCAP session not found")

    stored_path = (sess.metadata_json or {}).get("stored_path")
    if not stored_path or not Path(stored_path).is_file():
        raise HTTPException(status_code=404, detail="Stored PCAP file missing on disk")

    sess.status = "QUEUED"
    sess.progress_pct = 2.0
    db.commit()

    background_tasks.add_task(analyze_pcap_file_task, sess.id, stored_path, sess.data_source)
    log_audit_event(
        db,
        action="PCAP_ANALYZE_STARTED",
        resource_type="capture_session",
        resource_id=sess.id,
        user_id=current_user.id,
        username=current_user.username,
        commit=True,
    )
    return {"session_id": sess.id, "status": sess.status, "message": "PCAP analysis queued in background worker."}


@pcap_router.get("/sessions")
def list_sessions(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    sessions = db.query(CaptureSession).order_by(CaptureSession.created_at.desc()).limit(50).all()
    return [
        {
            "id": s.id,
            "name": s.name,
            "mode": s.mode,
            "data_source": s.data_source,
            "interface_name": s.interface_name,
            "source_filename": s.source_filename,
            "status": s.status,
            "progress_pct": s.progress_pct,
            "total_packets": s.total_packets,
            "total_flows": s.total_flows,
            "benign_count": s.benign_count,
            "malicious_count": s.malicious_count,
            "anomaly_count": s.anomaly_count,
            "started_at": s.started_at,
            "ended_at": s.ended_at,
            "error_message": s.error_message,
        }
        for s in sessions
    ]


@pcap_router.get("/{session_id}/status")
def get_pcap_status(
    session_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    sess = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")
    return {
        "session_id": sess.id,
        "name": sess.name,
        "status": sess.status,
        "progress_pct": sess.progress_pct,
        "total_packets": sess.total_packets,
        "total_flows": sess.total_flows,
        "benign_count": sess.benign_count,
        "malicious_count": sess.malicious_count,
        "anomaly_count": sess.anomaly_count,
        "data_source": sess.data_source,
        "error_message": sess.error_message,
    }


@pcap_router.get("/{session_id}/results")
def get_pcap_results(
    session_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    sess = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")

    flows = (
        db.query(NetworkFlow)
        .filter(NetworkFlow.session_id == session_id)
        .order_by(NetworkFlow.is_anomaly.desc(), NetworkFlow.packets_per_sec.desc())
        .limit(300)
        .all()
    )
    detections = (
        db.query(DetectionEvent)
        .filter(DetectionEvent.session_id == session_id)
        .order_by(DetectionEvent.detected_at.desc())
        .limit(200)
        .all()
    )

    return {
        "session": {
            "id": sess.id,
            "name": sess.name,
            "mode": sess.mode,
            "data_source": sess.data_source,
            "source_filename": sess.source_filename,
            "status": sess.status,
            "progress_pct": sess.progress_pct,
            "total_packets": sess.total_packets,
            "total_flows": sess.total_flows,
            "benign_count": sess.benign_count,
            "malicious_count": sess.malicious_count,
            "anomaly_count": sess.anomaly_count,
        },
        "flows": [
            {
                "id": f.id,
                "src_ip": f.src_ip,
                "dst_ip": f.dst_ip,
                "src_port": f.src_port,
                "dst_port": f.dst_port,
                "protocol": f.protocol,
                "packet_count": f.packet_count,
                "byte_count": f.byte_count,
                "packets_per_sec": f.packets_per_sec,
                "unique_dst_ports_by_src": f.unique_dst_ports_by_src,
                "predicted_label": f.predicted_label,
                "confidence": f.confidence,
                "severity": f.severity,
                "is_anomaly": f.is_anomaly,
            }
            for f in flows
        ],
        "detections": [
            {
                "id": d.id,
                "attack_category": d.attack_category,
                "src_ip": d.src_ip,
                "dst_ip": d.dst_ip,
                "dst_port": d.dst_port,
                "severity": d.severity,
                "confidence": d.confidence,
                "summary": d.summary,
                "detection_source": d.detection_source,
            }
            for d in detections
        ],
    }


@dataset_router.get("/presets")
def list_dataset_presets(_: User = Depends(get_current_user)):
    return DATASET_PRESETS


@dataset_router.post("/upload")
async def upload_csv_dataset(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    settings = get_settings()
    orig_name = _sanitize_filename(file.filename or "dataset.csv")
    if Path(orig_name).suffix.lower() != ".csv":
        raise HTTPException(status_code=400, detail="Only .csv files are supported for dataset import")

    raw = await file.read()
    max_bytes = settings.MAX_UPLOAD_MB * 1024 * 1024
    if len(raw) == 0:
        raise HTTPException(status_code=400, detail="Uploaded CSV file is empty")
    if len(raw) > max_bytes:
        raise HTTPException(status_code=413, detail=f"File exceeds MAX_UPLOAD_MB ({settings.MAX_UPLOAD_MB} MB)")

    stored_name = f"{uuid.uuid4().hex}_{orig_name}"
    dest = settings.data_path / "datasets" / stored_name
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(raw)

    preview_df = pd.read_csv(dest, nrows=5)
    cols = [str(c).strip() for c in preview_df.columns]
    suggested_preset = detect_csv_preset(cols)

    session = CaptureSession(
        name=f"Dataset: {orig_name}",
        mode="DATASET_CSV",
        data_source=DataSourceType.DATASET_CSV.value,
        source_filename=orig_name,
        status="UPLOADED",
        created_by=current_user.id,
        metadata_json={"stored_path": str(dest), "columns": cols, "suggested_preset": suggested_preset},
    )
    db.add(session)
    db.commit()
    db.refresh(session)

    return {
        "session_id": session.id,
        "filename": orig_name,
        "columns": cols,
        "suggested_preset": suggested_preset,
        "preview_rows": preview_df.fillna("").to_dict(orient="records"),
    }


@dataset_router.post("/analyze")
def analyze_csv_dataset(
    payload: AnalyzeDatasetRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    sess = db.query(CaptureSession).filter(CaptureSession.id == payload.session_id).first()
    if not sess:
        raise HTTPException(status_code=404, detail="Dataset session not found")
    stored_path = (sess.metadata_json or {}).get("stored_path")
    if not stored_path or not Path(stored_path).is_file():
        raise HTTPException(status_code=404, detail="Dataset CSV file not found")

    result = ingest_csv_dataset(
        db_session_id=sess.id,
        csv_path=stored_path,
        preset=payload.preset,
        column_mapping=payload.column_mapping,
        max_rows=payload.max_rows,
        is_sample=(sess.data_source == DataSourceType.SIMULATED_LAB_SAMPLE.value),
    )
    log_audit_event(
        db,
        action="DATASET_ANALYZE",
        resource_type="capture_session",
        resource_id=sess.id,
        user_id=current_user.id,
        username=current_user.username,
        details=result,
        commit=True,
    )
    return result


@dataset_router.get("/samples")
def list_lab_samples(_: User = Depends(get_current_user)):
    settings = get_settings()
    samples_dir = settings.data_path / "samples"
    files = []
    if samples_dir.is_dir():
        for p in sorted(samples_dir.iterdir()):
            if p.is_file() and p.suffix.lower() in {".pcap", ".pcapng", ".csv"}:
                files.append({"filename": p.name, "type": p.suffix.lower().lstrip("."), "size_bytes": p.stat().st_size})
    return files


@dataset_router.post("/samples/load")
def load_lab_sample(
    payload: LoadSampleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    settings = get_settings()
    sample_path = (settings.data_path / "samples" / Path(payload.sample_filename).name).resolve()
    samples_root = (settings.data_path / "samples").resolve()
    if not str(sample_path).startswith(str(samples_root)) or not sample_path.is_file():
        raise HTTPException(status_code=404, detail="Lab sample file not found")

    ext = sample_path.suffix.lower()
    if ext in {".pcap", ".pcapng"}:
        sess = CaptureSession(
            name=f"Lab Sample PCAP: {sample_path.name}",
            mode="PCAP_FILE",
            data_source=DataSourceType.SIMULATED_LAB_SAMPLE.value,
            source_filename=sample_path.name,
            status="PROCESSING",
            created_by=current_user.id,
            metadata_json={"stored_path": str(sample_path)},
        )
        db.add(sess)
        db.commit()
        db.refresh(sess)
        analyze_pcap_file_task(sess.id, str(sample_path), data_source=DataSourceType.SIMULATED_LAB_SAMPLE.value)
        return {"session_id": sess.id, "data_source": sess.data_source, "type": "pcap"}

    if ext == ".csv":
        sess = CaptureSession(
            name=f"Lab Sample CSV: {sample_path.name}",
            mode="DATASET_CSV",
            data_source=DataSourceType.SIMULATED_LAB_SAMPLE.value,
            source_filename=sample_path.name,
            status="PROCESSING",
            created_by=current_user.id,
            metadata_json={"stored_path": str(sample_path)},
        )
        db.add(sess)
        db.commit()
        db.refresh(sess)
        res = ingest_csv_dataset(sess.id, str(sample_path), preset="auto", is_sample=True)
        return {"session_id": sess.id, "data_source": sess.data_source, "type": "csv", **res}

    raise HTTPException(status_code=400, detail="Unsupported sample format")
