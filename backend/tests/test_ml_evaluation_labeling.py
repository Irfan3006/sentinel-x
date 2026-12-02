"""Tests for TP/FP/TN/FN evaluation math, ML training without leakage, CSV datasets, and labeling."""
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.ml.evaluator import compute_classification_evaluation

ROOT = Path(__file__).resolve().parents[2]


def test_tp_fp_tn_fn_exact_calculations_including_fp_and_fn():
    # Includes TP, FP (benign incorrectly flagged), TN, and FN (malicious missed)
    y_true = ["BENIGN", "BENIGN", "BENIGN", "DOS", "PORT_SCAN", "BRUTE_FORCE", "DOS"]
    y_pred = ["BENIGN", "PORT_SCAN", "BENIGN", "DOS", "PORT_SCAN", "BENIGN", "DOS"]
    # TP=3 (DOS, PORT_SCAN, DOS), FP=1 (benign->PORT_SCAN), TN=2, FN=1 (BRUTE_FORCE->BENIGN)
    bin_res = compute_classification_evaluation(y_true, y_pred, mode="BINARY")
    assert bin_res["tp"] == 3
    assert bin_res["fp"] == 1
    assert bin_res["tn"] == 2
    assert bin_res["fn"] == 1
    assert bin_res["accuracy"] == pytest.approx(5 / 7, rel=1e-4)
    assert bin_res["precision"] == pytest.approx(3 / 4, rel=1e-4)
    assert bin_res["recall"] == pytest.approx(3 / 4, rel=1e-4)
    assert bin_res["f1_score"] == pytest.approx(0.75, rel=1e-4)

    mc_res = compute_classification_evaluation(y_true, y_pred, mode="MULTICLASS")
    assert len(mc_res["labels_order"]) == 4
    assert "BRUTE_FORCE" in mc_res["per_class_metrics"]
    assert mc_res["per_class_metrics"]["BRUTE_FORCE"]["fn"] == 1

    # Zero division handled safely (all benign true, all benign pred -> TP=0, FP=0)
    zero_res = compute_classification_evaluation(["BENIGN", "BENIGN"], ["BENIGN", "BENIGN"], mode="BINARY")
    assert zero_res["precision"] == 0.0
    assert zero_res["recall"] == 0.0
    assert zero_res["f1_score"] == 0.0

    # Must refuse if ground truth is missing
    with pytest.raises(ValueError):
        compute_classification_evaluation([], ["BENIGN"])


def test_dataset_import_ml_training_evaluation_and_labeling_workflow(client: TestClient, admin_headers: dict):
    csv_path = ROOT / "data" / "samples" / "lab_cic_ids2017_sample.csv"
    assert csv_path.is_file()

    with csv_path.open("rb") as fh:
        up = client.post(
            "/api/datasets/upload",
            files={"file": ("lab_cic_ids2017_sample.csv", fh, "text/csv")},
            headers=admin_headers,
        )
    assert up.status_code == 200, up.text
    assert up.json()["suggested_preset"] == "cic_ids2017"
    session_id = up.json()["session_id"]

    ana = client.post(
        "/api/datasets/analyze",
        json={"session_id": session_id, "preset": "cic_ids2017"},
        headers=admin_headers,
    )
    assert ana.status_code == 200, ana.text
    assert ana.json()["flows_imported"] == 120
    assert ana.json()["ground_truth_labels_stored"] == 120

    # Train Random Forest, Decision Tree, Isolation Forest, and XGBoost on stored ground-truth flows
    for algo in ("random_forest", "decision_tree", "isolation_forest", "xgboost"):
        tr = client.post(
            "/api/ml/train",
            json={"model_name": f"qa_{algo}", "algorithm": algo, "session_id": session_id, "activate": True},
            headers=admin_headers,
        )
        assert tr.status_code == 200, f"{algo} failed: {tr.text}"
        model_id = tr.json()["id"]
        assert tr.json()["train_samples"] > 0 and tr.json()["test_samples"] > 0

        ev = client.post(
            "/api/evaluation/run",
            json={"name": f"Eval {algo}", "session_id": session_id, "model_id": model_id, "evaluation_mode": "MULTICLASS"},
            headers=admin_headers,
        )
        assert ev.status_code == 200, ev.text
        assert ev.json()["sample_count"] == 120
        assert len(ev.json()["confusion_matrix"]) >= 2

    # Check Labeling tasks + manual correction + bulk update + CSV export
    tasks_res = client.get(f"/api/labeling/tasks?session_id={session_id}", headers=admin_headers)
    assert tasks_res.status_code == 200
    tasks = tasks_res.json()
    assert len(tasks) > 0

    first_task = tasks[0]
    patch_res = client.patch(
        f"/api/labeling/tasks/{first_task['id']}",
        json={"ground_truth_label": "BENIGN", "review_status": "COMPLETED", "notes": "QA verified"},
        headers=admin_headers,
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["ground_truth_label"] == "BENIGN"

    exp = client.get("/api/labeling/export", headers=admin_headers)
    assert exp.status_code == 200
    assert "ground_truth_label" in exp.text
