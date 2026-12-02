from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.constants import RoleName
from app.core.security import get_current_user, require_roles
from app.database.session import get_db
from app.ml.evaluator import compute_classification_evaluation
from app.ml.pipeline import predict_with_model, prepare_feature_dataframe, train_ml_model
from app.models.entities import EvaluationResult, GroundTruthLabel, MLModel, NetworkFlow, User
from app.services.audit import log_audit_event

eval_router = APIRouter(prefix="/api/evaluation", tags=["Evaluation Metrics"])
ml_router = APIRouter(prefix="/api/ml", tags=["Machine Learning"])


class RunEvaluationRequest(BaseModel):
    name: str = "Ground-Truth Detection Evaluation"
    session_id: Optional[str] = None
    model_id: Optional[str] = None
    evaluation_mode: str = "BINARY"  # BINARY or MULTICLASS


class TrainModelRequest(BaseModel):
    model_name: str = "sentinel_detector"
    algorithm: str = "random_forest"  # random_forest, decision_tree, isolation_forest, gradient_boosting, xgboost
    session_id: Optional[str] = None
    test_size: float = Field(default=0.25, ge=0.1, le=0.5)
    activate: bool = True


@eval_router.post("/run")
def run_evaluation(
    payload: RunEvaluationRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    gt_q = db.query(GroundTruthLabel).filter(GroundTruthLabel.flow_id.isnot(None))
    if payload.session_id:
        gt_q = gt_q.filter(GroundTruthLabel.session_id == payload.session_id)
    gt_rows = gt_q.all()

    if not gt_rows:
        raise HTTPException(
            status_code=400,
            detail="Cannot compute TP/FP/TN/FN: no verified ground-truth labels found. Import a labeled dataset or label flows via Labeling Tasks first.",
        )

    flow_ids = [g.flow_id for g in gt_rows if g.flow_id]
    flows_map = {
        f.id: f
        for f in db.query(NetworkFlow).filter(NetworkFlow.id.in_(flow_ids)).all()
    }

    paired_flows: list[NetworkFlow] = []
    y_true: list[str] = []
    for g in gt_rows:
        fl = flows_map.get(g.flow_id)
        if fl:
            paired_flows.append(fl)
            y_true.append(g.true_label)

    if not paired_flows:
        raise HTTPException(status_code=400, detail="No matching flows found for stored ground-truth labels.")

    model_used: Optional[MLModel] = None
    if payload.model_id:
        model_used = db.query(MLModel).filter(MLModel.id == payload.model_id).first()
        if not model_used:
            raise HTTPException(status_code=404, detail="Selected ML model not found")
        preds = predict_with_model(
            model_used.artifact_path,
            [
                {
                    "protocol": f.protocol,
                    "src_port": f.src_port,
                    "dst_port": f.dst_port,
                    "duration_sec": f.duration_sec,
                    "packet_count": f.packet_count,
                    "byte_count": f.byte_count,
                    "packets_per_sec": f.packets_per_sec,
                    "bytes_per_sec": f.bytes_per_sec,
                    "avg_packet_size": f.avg_packet_size,
                    "syn_count": f.syn_count,
                    "ack_count": f.ack_count,
                    "fin_count": f.fin_count,
                    "rst_count": f.rst_count,
                    "unique_dst_ports_by_src": f.unique_dst_ports_by_src,
                }
                for f in paired_flows
            ],
        )
        y_pred = [p["predicted_label"] for p in preds]
        data_source = f"MODEL_EVALUATION ({model_used.algorithm} {model_used.version})"
    else:
        y_pred = [f.predicted_label for f in paired_flows]
        data_source = "GROUND_TRUTH_VS_PIPELINE_PREDICTION"

    metrics = compute_classification_evaluation(y_true, y_pred, mode=payload.evaluation_mode)

    ev = EvaluationResult(
        name=payload.name,
        model_id=model_used.id if model_used else None,
        session_id=payload.session_id,
        evaluation_mode=metrics["evaluation_mode"],
        data_source=data_source,
        sample_count=metrics["sample_count"],
        tp=metrics["tp"],
        fp=metrics["fp"],
        tn=metrics["tn"],
        fn=metrics["fn"],
        accuracy=metrics["accuracy"],
        precision=metrics["precision"],
        recall=metrics["recall"],
        f1_score=metrics["f1_score"],
        labels_order=metrics["labels_order"],
        confusion_matrix=metrics["confusion_matrix"],
        per_class_metrics=metrics["per_class_metrics"],
        notes=f"Evaluated {len(y_true)} ground-truth verified flows.",
    )
    db.add(ev)
    log_audit_event(
        db,
        action="EVALUATION_RUN",
        resource_type="evaluation_result",
        resource_id=ev.id,
        user_id=current_user.id,
        username=current_user.username,
        details={"tp": ev.tp, "fp": ev.fp, "tn": ev.tn, "fn": ev.fn, "f1": ev.f1_score},
    )
    db.commit()
    db.refresh(ev)
    return _eval_to_dict(ev)


def _eval_to_dict(e: EvaluationResult) -> dict:
    return {
        "id": e.id,
        "name": e.name,
        "model_id": e.model_id,
        "session_id": e.session_id,
        "evaluation_mode": e.evaluation_mode,
        "data_source": e.data_source,
        "sample_count": e.sample_count,
        "tp": e.tp,
        "fp": e.fp,
        "tn": e.tn,
        "fn": e.fn,
        "accuracy": e.accuracy,
        "precision": e.precision,
        "recall": e.recall,
        "f1_score": e.f1_score,
        "labels_order": e.labels_order,
        "confusion_matrix": e.confusion_matrix,
        "per_class_metrics": e.per_class_metrics,
        "notes": e.notes,
        "created_at": e.created_at,
    }


@eval_router.get("/results")
def list_evaluation_results(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    rows = db.query(EvaluationResult).order_by(EvaluationResult.created_at.desc()).limit(50).all()
    return [_eval_to_dict(e) for e in rows]


@eval_router.get("/confusion-matrix")
def get_latest_confusion_matrix(
    evaluation_id: Optional[str] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    q = db.query(EvaluationResult)
    if evaluation_id:
        ev = q.filter(EvaluationResult.id == evaluation_id).first()
    else:
        ev = q.order_by(EvaluationResult.created_at.desc()).first()
    if not ev:
        return {"available": False, "message": "No ground-truth evaluation results recorded yet."}
    return {"available": True, **_eval_to_dict(ev)}


@ml_router.get("/models")
def list_ml_models(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    models = db.query(MLModel).order_by(MLModel.created_at.desc()).all()
    return [
        {
            "id": m.id,
            "name": m.name,
            "algorithm": m.algorithm,
            "version": m.version,
            "dataset_source": m.dataset_source,
            "is_active": m.is_active,
            "feature_columns": m.feature_columns,
            "class_labels": m.class_labels,
            "hyperparameters": m.hyperparameters,
            "training_metrics": m.training_metrics,
            "train_samples": m.train_samples,
            "test_samples": m.test_samples,
            "created_at": m.created_at,
        }
        for m in models
    ]


@ml_router.post("/train")
def train_model_endpoint(
    payload: TrainModelRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    gt_q = db.query(GroundTruthLabel).filter(GroundTruthLabel.flow_id.isnot(None))
    if payload.session_id:
        gt_q = gt_q.filter(GroundTruthLabel.session_id == payload.session_id)
    gt_rows = gt_q.all()

    if len(gt_rows) < 12:
        raise HTTPException(
            status_code=400,
            detail="At least 12 ground-truth labeled flows are required to train an ML model. Import a labeled CSV dataset or sample dataset first.",
        )

    flow_ids = [g.flow_id for g in gt_rows if g.flow_id]
    flows_map = {f.id: f for f in db.query(NetworkFlow).filter(NetworkFlow.id.in_(flow_ids)).all()}

    records = []
    labels = []
    for g in gt_rows:
        fl = flows_map.get(g.flow_id)
        if fl:
            records.append(
                {
                    "protocol": fl.protocol,
                    "src_port": fl.src_port,
                    "dst_port": fl.dst_port,
                    "duration_sec": fl.duration_sec,
                    "packet_count": fl.packet_count,
                    "byte_count": fl.byte_count,
                    "packets_per_sec": fl.packets_per_sec,
                    "bytes_per_sec": fl.bytes_per_sec,
                    "avg_packet_size": fl.avg_packet_size,
                    "syn_count": fl.syn_count,
                    "ack_count": fl.ack_count,
                    "fin_count": fl.fin_count,
                    "rst_count": fl.rst_count,
                    "unique_dst_ports_by_src": fl.unique_dst_ports_by_src,
                }
            )
            labels.append(g.true_label)

    df_features = prepare_feature_dataframe(records)
    try:
        trained = train_ml_model(
            df_features=df_features,
            labels=labels,
            algorithm=payload.algorithm,
            model_name=payload.model_name,
            dataset_source=f"GROUND_TRUTH_FLOWS (session={payload.session_id or 'all'})",
            test_size=payload.test_size,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if payload.activate:
        db.query(MLModel).update({MLModel.is_active: False})

    model_rec = MLModel(
        name=trained["name"],
        algorithm=trained["algorithm"],
        version=trained["version"],
        artifact_path=trained["artifact_path"],
        dataset_source=trained["dataset_source"],
        is_active=payload.activate,
        feature_columns=trained["feature_columns"],
        class_labels=trained["class_labels"],
        hyperparameters=trained["hyperparameters"],
        training_metrics=trained["training_metrics"],
        train_samples=trained["train_samples"],
        test_samples=trained["test_samples"],
        trained_by=current_user.id,
    )
    db.add(model_rec)
    log_audit_event(
        db,
        action="ML_MODEL_TRAINED",
        resource_type="ml_model",
        user_id=current_user.id,
        username=current_user.username,
        details={"algorithm": model_rec.algorithm, "version": model_rec.version},
    )
    db.commit()
    db.refresh(model_rec)
    return {
        "id": model_rec.id,
        "name": model_rec.name,
        "algorithm": model_rec.algorithm,
        "version": model_rec.version,
        "is_active": model_rec.is_active,
        "train_samples": model_rec.train_samples,
        "test_samples": model_rec.test_samples,
        "training_metrics": model_rec.training_metrics,
    }


@ml_router.post("/models/{model_id}/activate")
def activate_model(
    model_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleName.ADMIN.value, RoleName.ANALYST.value)),
):
    model_rec = db.query(MLModel).filter(MLModel.id == model_id).first()
    if not model_rec:
        raise HTTPException(status_code=404, detail="ML model not found")
    db.query(MLModel).update({MLModel.is_active: False})
    model_rec.is_active = True
    db.commit()
    return {"id": model_rec.id, "is_active": True}
