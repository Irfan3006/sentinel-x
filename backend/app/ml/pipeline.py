from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
import uuid
import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import GradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, OneHotEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

from app.core.config import get_settings
from app.core.constants import TrafficLabel
from app.ml.evaluator import compute_classification_evaluation, normalize_label

CATEGORICAL_FEATURES = ["protocol"]
NUMERIC_FEATURES = [
    "src_port",
    "dst_port",
    "duration_sec",
    "packet_count",
    "byte_count",
    "packets_per_sec",
    "bytes_per_sec",
    "avg_packet_size",
    "syn_count",
    "ack_count",
    "fin_count",
    "rst_count",
    "unique_dst_ports_by_src",
]
ALL_FLOW_FEATURES = CATEGORICAL_FEATURES + NUMERIC_FEATURES


def _build_preprocessor(scale_numeric: bool = True) -> ColumnTransformer:
    num_steps: list[tuple[str, Any]] = [("imputer", SimpleImputer(strategy="median"))]
    if scale_numeric:
        num_steps.append(("scaler", StandardScaler()))
    cat_steps = [
        ("imputer", SimpleImputer(strategy="constant", fill_value="OTHER")),
        ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
    ]
    return ColumnTransformer(
        transformers=[
            ("num", Pipeline(num_steps), NUMERIC_FEATURES),
            ("cat", Pipeline(cat_steps), CATEGORICAL_FEATURES),
        ],
        remainder="drop",
    )


def prepare_feature_dataframe(records: list[dict[str, Any]]) -> pd.DataFrame:
    rows = []
    for rec in records:
        feat = rec.get("features_json") if isinstance(rec.get("features_json"), dict) else {}
        row = {
            "protocol": str(rec.get("protocol") or feat.get("protocol") or "OTHER").upper(),
            "src_port": pd.to_numeric(rec.get("src_port", feat.get("src_port", 0)), errors="coerce"),
            "dst_port": pd.to_numeric(rec.get("dst_port", feat.get("dst_port", 0)), errors="coerce"),
            "duration_sec": pd.to_numeric(rec.get("duration_sec", feat.get("duration_sec", 0.0)), errors="coerce"),
            "packet_count": pd.to_numeric(rec.get("packet_count", feat.get("packet_count", 1)), errors="coerce"),
            "byte_count": pd.to_numeric(rec.get("byte_count", feat.get("byte_count", 0)), errors="coerce"),
            "packets_per_sec": pd.to_numeric(rec.get("packets_per_sec", feat.get("packets_per_sec", 0.0)), errors="coerce"),
            "bytes_per_sec": pd.to_numeric(rec.get("bytes_per_sec", feat.get("bytes_per_sec", 0.0)), errors="coerce"),
            "avg_packet_size": pd.to_numeric(rec.get("avg_packet_size", feat.get("avg_packet_size", 0.0)), errors="coerce"),
            "syn_count": pd.to_numeric(rec.get("syn_count", feat.get("syn_count", 0)), errors="coerce"),
            "ack_count": pd.to_numeric(rec.get("ack_count", feat.get("ack_count", 0)), errors="coerce"),
            "fin_count": pd.to_numeric(rec.get("fin_count", feat.get("fin_count", 0)), errors="coerce"),
            "rst_count": pd.to_numeric(rec.get("rst_count", feat.get("rst_count", 0)), errors="coerce"),
            "unique_dst_ports_by_src": pd.to_numeric(
                rec.get("unique_dst_ports_by_src", feat.get("unique_dst_ports_by_src", 1)), errors="coerce"
            ),
        }
        rows.append(row)
    df = pd.DataFrame(rows, columns=ALL_FLOW_FEATURES)
    for col in NUMERIC_FEATURES:
        df[col] = df[col].replace([np.inf, -np.inf], np.nan)
    return df


def train_ml_model(
    df_features: pd.DataFrame,
    labels: list[str],
    algorithm: str = "random_forest",
    model_name: str = "sentinel_detector",
    dataset_source: str = "LABELED_DATASET",
    test_size: float = 0.25,
) -> dict[str, Any]:
    if len(df_features) < 12:
        raise ValueError("At least 12 labeled samples are required to perform a valid train/test split.")

    y_clean = [normalize_label(v) for v in labels]
    unique_classes = sorted(set(y_clean))
    if algorithm != "isolation_forest" and len(unique_classes) < 2:
        raise ValueError(
            f"Supervised training requires at least 2 distinct traffic classes; got {unique_classes}"
        )

    # Check if stratified split is possible (every class >= 2 samples)
    counts = pd.Series(y_clean).value_counts()
    can_stratify = (counts.min() >= 2) and (int(len(y_clean) * test_size) >= len(unique_classes))
    stratify_vec = y_clean if can_stratify else None

    # Split BEFORE fitting preprocessor to strictly prevent data leakage
    X_train, X_test, y_train, y_test = train_test_split(
        df_features[ALL_FLOW_FEATURES],
        y_clean,
        test_size=test_size,
        random_state=42,
        stratify=stratify_vec,
    )

    algo = algorithm.lower()
    preprocessor = _build_preprocessor(scale_numeric=True)
    label_encoder: Optional[LabelEncoder] = None
    hyperparams: dict[str, Any] = {}

    if algo == "random_forest":
        clf = RandomForestClassifier(
            n_estimators=120,
            max_depth=16,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        )
        hyperparams = {"n_estimators": 120, "max_depth": 16, "class_weight": "balanced"}
        pipeline = Pipeline([("prep", preprocessor), ("clf", clf)])
        pipeline.fit(X_train, y_train)
        y_pred_test = list(pipeline.predict(X_test))

    elif algo == "decision_tree":
        clf = DecisionTreeClassifier(max_depth=12, class_weight="balanced", random_state=42)
        hyperparams = {"max_depth": 12, "class_weight": "balanced"}
        pipeline = Pipeline([("prep", preprocessor), ("clf", clf)])
        pipeline.fit(X_train, y_train)
        y_pred_test = list(pipeline.predict(X_test))

    elif algo == "gradient_boosting":
        clf = GradientBoostingClassifier(n_estimators=100, learning_rate=0.1, max_depth=4, random_state=42)
        hyperparams = {"n_estimators": 100, "learning_rate": 0.1, "max_depth": 4}
        pipeline = Pipeline([("prep", preprocessor), ("clf", clf)])
        pipeline.fit(X_train, y_train)
        y_pred_test = list(pipeline.predict(X_test))

    elif algo == "xgboost":
        from xgboost import XGBClassifier

        label_encoder = LabelEncoder()
        y_train_enc = label_encoder.fit_transform(y_train)
        clf = XGBClassifier(
            n_estimators=120,
            max_depth=6,
            learning_rate=0.1,
            eval_metric="mlogloss" if len(label_encoder.classes_) > 2 else "logloss",
            random_state=42,
        )
        hyperparams = {"n_estimators": 120, "max_depth": 6, "learning_rate": 0.1}
        pipeline = Pipeline([("prep", preprocessor), ("clf", clf)])
        pipeline.fit(X_train, y_train_enc)
        pred_enc = pipeline.predict(X_test)
        y_pred_test = list(label_encoder.inverse_transform(pred_enc))

    elif algo == "isolation_forest":
        benign_fraction = sum(1 for y in y_train if y != TrafficLabel.BENIGN.value) / max(len(y_train), 1)
        contamination = float(min(0.45, max(0.05, benign_fraction or 0.15)))
        clf = IsolationForest(n_estimators=120, contamination=contamination, random_state=42)
        hyperparams = {"n_estimators": 120, "contamination": round(contamination, 3)}
        pipeline = Pipeline([("prep", preprocessor), ("clf", clf)])
        # Fit unsupervised detector ONLY on training split
        pipeline.fit(X_train)
        raw_preds = pipeline.predict(X_test)
        y_pred_test = [
            TrafficLabel.BENIGN.value if p == 1 else TrafficLabel.UNKNOWN.value
            for p in raw_preds
        ]
    else:
        raise ValueError(f"Unsupported ML algorithm: {algorithm}")

    eval_mode = "BINARY" if algo == "isolation_forest" or len(unique_classes) == 2 else "MULTICLASS"
    test_eval = compute_classification_evaluation(y_test, y_pred_test, mode=eval_mode)

    settings = get_settings()
    version = datetime.now(timezone.utc).strftime("v%Y%m%d_%H%M%S")
    artifact_filename = f"{model_name}_{algo}_{version}_{uuid.uuid4().hex[:6]}.joblib"
    artifact_path = settings.models_path / artifact_filename

    bundle = {
        "algorithm": algo,
        "pipeline": pipeline,
        "label_encoder": label_encoder,
        "feature_columns": ALL_FLOW_FEATURES,
        "class_labels": unique_classes,
        "version": version,
    }
    joblib.dump(bundle, artifact_path)

    return {
        "name": model_name,
        "algorithm": algo,
        "version": version,
        "artifact_path": str(artifact_path),
        "dataset_source": dataset_source,
        "feature_columns": ALL_FLOW_FEATURES,
        "class_labels": unique_classes,
        "hyperparameters": hyperparams,
        "training_metrics": test_eval,
        "train_samples": len(X_train),
        "test_samples": len(X_test),
    }


def predict_with_model(artifact_path: str, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    path_obj = Path(artifact_path)
    if not path_obj.is_file():
        raise FileNotFoundError(f"Model artifact not found at {artifact_path}")

    bundle = joblib.load(path_obj)
    pipeline: Pipeline = bundle["pipeline"]
    algo: str = bundle["algorithm"]
    label_encoder: Optional[LabelEncoder] = bundle.get("label_encoder")

    df = prepare_feature_dataframe(records)
    results: list[dict[str, Any]] = []

    if algo == "isolation_forest":
        preds = pipeline.predict(df)
        scores = pipeline.decision_function(df)
        for pred, score in zip(preds, scores):
            is_anom = int(pred) == -1
            # Map decision_function to [0, 1] anomaly probability proxy
            anom_score = float(min(0.99, max(0.05, 0.5 - float(score))))
            results.append(
                {
                    "predicted_label": TrafficLabel.UNKNOWN.value if is_anom else TrafficLabel.BENIGN.value,
                    "confidence": round(anom_score if is_anom else (1.0 - anom_score), 4),
                    "anomaly_score": round(anom_score, 4),
                }
            )
        return results

    raw_preds = pipeline.predict(df)
    probs = pipeline.predict_proba(df) if hasattr(pipeline, "predict_proba") else None

    if label_encoder is not None:
        labels = list(label_encoder.inverse_transform(raw_preds))
    else:
        labels = [str(p) for p in raw_preds]

    for idx, lbl in enumerate(labels):
        conf = float(np.max(probs[idx])) if probs is not None else 0.80
        anom_score = conf if lbl != TrafficLabel.BENIGN.value else round(1.0 - conf, 4)
        results.append(
            {
                "predicted_label": lbl,
                "confidence": round(conf, 4),
                "anomaly_score": round(anom_score, 4),
            }
        )
    return results
