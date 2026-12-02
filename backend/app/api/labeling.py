import csv
import io
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.agents.labeling_agent import run_labeling_agent
from app.core.constants import LabelingStatus, RoleName, TrafficLabel
from app.core.security import get_current_user, require_roles
from app.database.session import get_db
from app.models.entities import GroundTruthLabel, LabelingTask, NetworkFlow, User

router = APIRouter(prefix="/api/labeling", tags=["Labeling Tasks"])


class CreateLabelingTasksRequest(BaseModel):
    session_id: Optional[str] = None
    flow_id: Optional[str] = None
    predicted_label: Optional[str] = None
    ground_truth_label: Optional[str] = None
    notes: str = ""


class UpdateLabelingTaskRequest(BaseModel):
    ground_truth_label: Optional[str] = None
    review_status: Optional[str] = None
    notes: Optional[str] = None


class BulkLabelRequest(BaseModel):
    task_ids: list[str]
    ground_truth_label: str
    review_status: str = LabelingStatus.COMPLETED.value
    notes: str = "Bulk human-in-the-loop verification"


def _serialize_task(task: LabelingTask, gt: Optional[GroundTruthLabel]) -> dict:
    return {
        "id": task.id,
        "flow_id": task.flow_id,
        "session_id": task.session_id,
        "features_snapshot": task.features_snapshot,
        "predicted_label": task.predicted_label,
        "confidence_score": task.confidence_score,
        "explanation": task.explanation,
        "assigned_agent": task.assigned_agent,
        "ground_truth_label": gt.true_label if gt else None,
        "ground_truth_source": gt.source if gt else None,
        "review_status": task.review_status,
        "reviewed_at": task.reviewed_at,
        "history_json": task.history_json,
        "created_at": task.created_at,
    }


@router.get("/tasks")
def list_labeling_tasks(
    review_status: Optional[str] = None,
    predicted_label: Optional[str] = None,
    session_id: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = db.query(LabelingTask)
    if review_status:
        q = q.filter(LabelingTask.review_status == review_status.upper())
    if predicted_label:
        q = q.filter(LabelingTask.predicted_label == predicted_label.upper())
    if session_id:
        q = q.filter(LabelingTask.session_id == session_id)

    tasks = q.order_by(LabelingTask.created_at.desc()).limit(limit).all()
    task_ids = [t.id for t in tasks]
    flow_ids = [t.flow_id for t in tasks if t.flow_id]

    gt_by_task = {}
    gt_by_flow = {}
    if task_ids or flow_ids:
        gts = (
            db.query(GroundTruthLabel)
            .filter(
                (GroundTruthLabel.labeling_task_id.in_(task_ids))
                | (GroundTruthLabel.flow_id.in_(flow_ids))
            )
            .order_by(GroundTruthLabel.verified_at.desc())
            .all()
        )
        for g in gts:
            if g.labeling_task_id and g.labeling_task_id not in gt_by_task:
                gt_by_task[g.labeling_task_id] = g
            if g.flow_id and g.flow_id not in gt_by_flow:
                gt_by_flow[g.flow_id] = g

    return [
        _serialize_task(t, gt_by_task.get(t.id) or gt_by_flow.get(t.flow_id))
        for t in tasks
    ]


@router.post("/tasks")
def create_labeling_tasks(
    payload: CreateLabelingTasksRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    if payload.flow_id:
        flow = db.query(NetworkFlow).filter(NetworkFlow.id == payload.flow_id).first()
        if not flow:
            raise HTTPException(status_code=404, detail="Flow not found")
        pred_lbl = (payload.predicted_label or flow.predicted_label).upper()
        task = LabelingTask(
            flow_id=flow.id,
            session_id=flow.session_id,
            features_snapshot={
                "src_ip": flow.src_ip,
                "dst_ip": flow.dst_ip,
                "src_port": flow.src_port,
                "dst_port": flow.dst_port,
                "protocol": flow.protocol,
                "packet_count": flow.packet_count,
                "packets_per_sec": flow.packets_per_sec,
            },
            predicted_label=pred_lbl,
            confidence_score=flow.confidence,
            explanation=payload.notes or "Manually queued labeling task",
            assigned_agent="Labeling Agent",
            review_status=LabelingStatus.COMPLETED.value if payload.ground_truth_label else LabelingStatus.PENDING.value,
            history_json=[{"timestamp": datetime.now(timezone.utc).isoformat(), "actor": current_user.username, "action": "CREATED"}],
        )
        db.add(task)
        db.flush()
        gt = None
        if payload.ground_truth_label:
            gt = GroundTruthLabel(
                labeling_task_id=task.id,
                flow_id=flow.id,
                session_id=flow.session_id,
                true_label=payload.ground_truth_label.upper(),
                source="HUMAN_ANALYST",
                labeled_by=current_user.id,
                notes=payload.notes,
            )
            db.add(gt)
        db.commit()
        db.refresh(task)
        return _serialize_task(task, gt)

    res = run_labeling_agent(db, session_id=payload.session_id)
    return res


@router.patch("/tasks/{task_id}")
def update_labeling_task(
    task_id: str,
    payload: UpdateLabelingTaskRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    task = db.query(LabelingTask).filter(LabelingTask.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Labeling task not found")

    now = datetime.now(timezone.utc)
    hist = list(task.history_json or [])

    if payload.review_status:
        status_val = payload.review_status.upper()
        if status_val not in {s.value for s in LabelingStatus}:
            raise HTTPException(status_code=400, detail="Invalid labeling review status")
        task.review_status = status_val

    gt: Optional[GroundTruthLabel] = None
    if payload.ground_truth_label:
        gt_label = payload.ground_truth_label.upper()
        if gt_label not in {t.value for t in TrafficLabel}:
            raise HTTPException(status_code=400, detail=f"Invalid label '{gt_label}'")

        # Store ground-truth strictly separate from predicted_label
        gt = db.query(GroundTruthLabel).filter(GroundTruthLabel.labeling_task_id == task.id).first()
        if not gt and task.flow_id:
            gt = db.query(GroundTruthLabel).filter(GroundTruthLabel.flow_id == task.flow_id).first()

        if not gt:
            gt = GroundTruthLabel(
                labeling_task_id=task.id,
                flow_id=task.flow_id,
                session_id=task.session_id,
                true_label=gt_label,
                source="HUMAN_ANALYST",
                labeled_by=current_user.id,
                notes=payload.notes or "",
                verified_at=now,
            )
            db.add(gt)
        else:
            gt.true_label = gt_label
            gt.source = "HUMAN_ANALYST"
            gt.labeled_by = current_user.id
            gt.notes = payload.notes or gt.notes
            gt.verified_at = now

        if not payload.review_status:
            task.review_status = LabelingStatus.COMPLETED.value

        hist.append(
            {
                "timestamp": now.isoformat(),
                "actor": current_user.username,
                "action": "GROUND_TRUTH_SET",
                "predicted_label": task.predicted_label,
                "ground_truth_label": gt_label,
                "notes": payload.notes or "",
            }
        )

    task.reviewed_by = current_user.id
    task.reviewed_at = now
    task.history_json = hist
    db.commit()
    db.refresh(task)
    if gt:
        db.refresh(gt)
    return _serialize_task(task, gt)


@router.post("/bulk")
def bulk_label_tasks(
    payload: BulkLabelRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    gt_label = payload.ground_truth_label.upper()
    if gt_label not in {t.value for t in TrafficLabel}:
        raise HTTPException(status_code=400, detail="Invalid ground_truth_label")

    tasks = db.query(LabelingTask).filter(LabelingTask.id.in_(payload.task_ids)).all()
    now = datetime.now(timezone.utc)
    updated = 0
    for task in tasks:
        task.review_status = payload.review_status.upper()
        task.reviewed_by = current_user.id
        task.reviewed_at = now
        hist = list(task.history_json or [])
        hist.append(
            {
                "timestamp": now.isoformat(),
                "actor": current_user.username,
                "action": "BULK_GROUND_TRUTH_SET",
                "ground_truth_label": gt_label,
            }
        )
        task.history_json = hist

        gt = db.query(GroundTruthLabel).filter(GroundTruthLabel.labeling_task_id == task.id).first()
        if not gt:
            db.add(
                GroundTruthLabel(
                    labeling_task_id=task.id,
                    flow_id=task.flow_id,
                    session_id=task.session_id,
                    true_label=gt_label,
                    source="HUMAN_ANALYST",
                    labeled_by=current_user.id,
                    notes=payload.notes,
                    verified_at=now,
                )
            )
        else:
            gt.true_label = gt_label
            gt.labeled_by = current_user.id
            gt.verified_at = now
        updated += 1

    db.commit()
    return {"updated_count": updated, "ground_truth_label": gt_label}


@router.get("/export")
def export_labeled_dataset(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    gts = db.query(GroundTruthLabel).order_by(GroundTruthLabel.verified_at.desc()).limit(5000).all()
    flow_ids = [g.flow_id for g in gts if g.flow_id]
    flows_map = {f.id: f for f in db.query(NetworkFlow).filter(NetworkFlow.id.in_(flow_ids)).all()}

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "flow_id",
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "protocol",
            "duration_sec",
            "packet_count",
            "byte_count",
            "packets_per_sec",
            "bytes_per_sec",
            "syn_count",
            "ack_count",
            "fin_count",
            "rst_count",
            "unique_dst_ports_by_src",
            "predicted_label",
            "ground_truth_label",
            "ground_truth_source",
        ]
    )
    for g in gts:
        f = flows_map.get(g.flow_id)
        if not f:
            continue
        writer.writerow(
            [
                f.id,
                f.src_ip,
                f.dst_ip,
                f.src_port,
                f.dst_port,
                f.protocol,
                f.duration_sec,
                f.packet_count,
                f.byte_count,
                f.packets_per_sec,
                f.bytes_per_sec,
                f.syn_count,
                f.ack_count,
                f.fin_count,
                f.rst_count,
                f.unique_dst_ports_by_src,
                f.predicted_label,
                g.true_label,
                g.source,
            ]
        )
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinel_x_labeled_dataset.csv"},
    )
