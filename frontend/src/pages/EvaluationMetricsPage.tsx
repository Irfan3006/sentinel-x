import React, { useCallback, useEffect, useState } from "react";
import { BarChart3, Cpu, Play } from "lucide-react";
import api from "../services/api";
import type { EvaluationResultItem, MLModelItem } from "../types";
import { Card } from "../components/StatusBadges";

export default function EvaluationMetricsPage() {
  const [models, setModels] = useState<MLModelItem[]>([]);
  const [results, setResults] = useState<EvaluationResultItem[]>([]);
  const [selectedEval, setSelectedEval] = useState<EvaluationResultItem | null>(null);
  const [algorithm, setAlgorithm] = useState("random_forest");
  const [modelName, setModelName] = useState("sentinel_rf");
  const [evalMode, setEvalMode] = useState("BINARY");
  const [evalModelId, setEvalModelId] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const loadAll = useCallback(async () => {
    const [mRes, eRes] = await Promise.all([
      api.get<MLModelItem[]>("/ml/models"),
      api.get<EvaluationResultItem[]>("/evaluation/results"),
    ]);
    setModels(mRes.data);
    setResults(eRes.data);
    if (eRes.data.length > 0) {
      setSelectedEval((prev) => prev || eRes.data[0]);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleTrainModel = async () => {
    setErr("");
    setMsg("");
    setBusy(true);
    try {
      const res = await api.post("/ml/train", {
        model_name: modelName,
        algorithm,
        activate: true,
      });
      setMsg(
        `Trained ${res.data.algorithm} (${res.data.version}) on ${res.data.train_samples} train / ${res.data.test_samples} held-out test samples (Accuracy=${(res.data.training_metrics.accuracy * 100).toFixed(1)}%).`
      );
      await loadAll();
    } catch (e: unknown) {
      setErr((e as { response?: { data?: { detail?: string } } })?.response?.data?.detail || "Model training failed");
    } finally {
      setBusy(false);
    }
  };

  const handleRunEvaluation = async () => {
    setErr("");
    setMsg("");
    setBusy(true);
    try {
      const res = await api.post<EvaluationResultItem>("/evaluation/run", {
        name: `${evalMode} Verification Run`,
        evaluation_mode: evalMode,
        model_id: evalModelId || null,
      });
      setSelectedEval(res.data);
      setMsg("Evaluation completed against verified ground-truth labels.");
      await loadAll();
    } catch (e: unknown) {
      setErr((e as { response?: { data?: { detail?: string } } })?.response?.data?.detail || "Evaluation failed");
    } finally {
      setBusy(false);
    }
  };

  const handleActivate = async (id: string) => {
    await api.post(`/ml/models/${id}/activate`);
    await loadAll();
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">ML Training & Evaluation Metrics (TP / FP / TN / FN)</h1>
        <p className="text-xs text-slate-400">
          Leakage-free Scikit-learn/XGBoost model training and verified ground-truth confusion matrices
        </p>
      </div>

      {msg && <div className="p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-xs text-emerald-300">{msg}</div>}
      {err && <div className="p-3 rounded-lg bg-rose-500/15 border border-rose-500/30 text-xs text-rose-300">{err}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card title="Train ML Anomaly Detector" subtitle="Stratified train/test split before preprocessor fit (no leakage)">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Model Name</label>
              <input
                value={modelName}
                onChange={(e) => setModelName(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Algorithm</label>
              <select
                value={algorithm}
                onChange={(e) => setAlgorithm(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
              >
                <option value="random_forest">Random Forest</option>
                <option value="decision_tree">Decision Tree</option>
                <option value="gradient_boosting">Gradient Boosting</option>
                <option value="xgboost">XGBoost</option>
                <option value="isolation_forest">Isolation Forest</option>
              </select>
            </div>
            <button
              onClick={handleTrainModel}
              disabled={busy}
              className="inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs"
            >
              <Cpu className="w-3.5 h-3.5" /> Train & Activate
            </button>
          </div>
        </Card>

        <Card title="Run Ground-Truth Evaluation" subtitle="Requires stored ground-truth labels (never computed from predictions alone)">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Evaluation Mode</label>
              <select
                value={evalMode}
                onChange={(e) => setEvalMode(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
              >
                <option value="BINARY">Binary (Benign vs Malicious)</option>
                <option value="MULTICLASS">Multiclass (All Attack Types)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Target Predictor</label>
              <select
                value={evalModelId}
                onChange={(e) => setEvalModelId(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
              >
                <option value="">Hybrid Pipeline Predictions</option>
                {models.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.algorithm} ({m.version})
                  </option>
                ))}
              </select>
            </div>
            <button
              onClick={handleRunEvaluation}
              disabled={busy}
              className="inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs"
            >
              <Play className="w-3.5 h-3.5" /> Compute TP/FP/TN/FN
            </button>
          </div>
        </Card>
      </div>

      {selectedEval ? (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-3">
            {[
              { label: "True Positive (TP)", value: selectedEval.tp, cls: "text-emerald-400" },
              { label: "False Positive (FP)", value: selectedEval.fp, cls: "text-amber-400" },
              { label: "True Negative (TN)", value: selectedEval.tn, cls: "text-cyan-400" },
              { label: "False Negative (FN)", value: selectedEval.fn, cls: "text-rose-400" },
              { label: "Accuracy", value: `${(selectedEval.accuracy * 100).toFixed(2)}%`, cls: "text-slate-100" },
              { label: "Precision", value: `${(selectedEval.precision * 100).toFixed(2)}%`, cls: "text-slate-100" },
              { label: "Recall", value: `${(selectedEval.recall * 100).toFixed(2)}%`, cls: "text-slate-100" },
              { label: "F1-Score", value: `${(selectedEval.f1_score * 100).toFixed(2)}%`, cls: "text-cyan-300" },
            ].map((item) => (
              <div key={item.label} className="bg-[#0c1424] border border-[#1e2d4a] rounded-xl p-3">
                <div className="text-[11px] text-slate-400">{item.label}</div>
                <div className={`text-lg font-bold font-mono mt-1 ${item.cls}`}>{item.value}</div>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card title="Confusion Matrix" subtitle={`${selectedEval.evaluation_mode} • ${selectedEval.sample_count} verified samples`}>
              <div className="overflow-x-auto">
                <table className="w-full text-center text-xs font-mono border-collapse">
                  <thead>
                    <tr className="border-b border-[#1e2d4a] text-slate-400">
                      <th className="p-2 text-left">True \ Pred</th>
                      {selectedEval.labels_order.map((lbl) => (
                        <th key={lbl} className="p-2">
                          {lbl}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {selectedEval.labels_order.map((rowLbl, rIdx) => (
                      <tr key={rowLbl} className="border-b border-[#1e2d4a]/50">
                        <td className="p-2 text-left text-slate-300 font-semibold">{rowLbl}</td>
                        {(selectedEval.confusion_matrix[rIdx] || []).map((val, cIdx) => (
                          <td
                            key={cIdx}
                            className={`p-2 ${
                              rIdx === cIdx
                                ? "bg-emerald-500/20 text-emerald-300 font-bold"
                                : val > 0
                                ? "bg-rose-500/15 text-rose-300"
                                : "text-slate-500"
                            }`}
                          >
                            {val}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>

            <Card title="Per-Class Metrics" subtitle="Precision, Recall, F1-Score, and Support">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="border-b border-[#1e2d4a] text-slate-400">
                      <th className="py-2 pr-3">Class</th>
                      <th className="py-2 pr-3">Precision</th>
                      <th className="py-2 pr-3">Recall</th>
                      <th className="py-2 pr-3">F1</th>
                      <th className="py-2">Support</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1e2d4a]/60">
                    {Object.entries(selectedEval.per_class_metrics).map(([cls, m]) => (
                      <tr key={cls}>
                        <td className="py-1.5 pr-3 text-cyan-300">{cls}</td>
                        <td className="py-1.5 pr-3">{(m.precision * 100).toFixed(1)}%</td>
                        <td className="py-1.5 pr-3">{(m.recall * 100).toFixed(1)}%</td>
                        <td className="py-1.5 pr-3">{(m.f1_score * 100).toFixed(1)}%</td>
                        <td className="py-1.5">{m.support}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </div>
        </>
      ) : (
        <Card title="No Ground-Truth Evaluation Recorded Yet">
          <div className="flex items-center gap-2 text-xs text-slate-400 py-4">
            <BarChart3 className="w-4 h-4 text-cyan-400" />
            Import a labeled dataset (or label flows in Labeling Tasks), then click Compute TP/FP/TN/FN.
          </div>
        </Card>
      )}

      <Card title="Versioned ML Models">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1e2d4a] text-slate-400">
                <th className="py-2 pr-3">Name</th>
                <th className="py-2 pr-3">Algorithm</th>
                <th className="py-2 pr-3">Version</th>
                <th className="py-2 pr-3">Train / Test</th>
                <th className="py-2 pr-3">Test Accuracy</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60 font-mono text-[11px]">
              {models.map((m) => (
                <tr key={m.id}>
                  <td className="py-2 pr-3">{m.name}</td>
                  <td className="py-2 pr-3 text-cyan-300">{m.algorithm}</td>
                  <td className="py-2 pr-3">{m.version}</td>
                  <td className="py-2 pr-3">
                    {m.train_samples} / {m.test_samples}
                  </td>
                  <td className="py-2 pr-3">
                    {m.training_metrics?.accuracy != null
                      ? `${(Number(m.training_metrics.accuracy) * 100).toFixed(1)}%`
                      : "-"}
                  </td>
                  <td className="py-2 pr-3">{m.is_active ? "ACTIVE" : "STANDBY"}</td>
                  <td className="py-2">
                    {!m.is_active && (
                      <button
                        onClick={() => handleActivate(m.id)}
                        className="px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-300"
                      >
                        Activate
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {results.length > 1 && (
        <Card title="Evaluation History">
          <div className="flex flex-wrap gap-2">
            {results.map((r) => (
              <button
                key={r.id}
                onClick={() => setSelectedEval(r)}
                className={`px-3 py-1.5 rounded-lg text-xs border font-mono ${
                  selectedEval?.id === r.id
                    ? "bg-cyan-500/20 border-cyan-500/40 text-cyan-300"
                    : "bg-[#060b14] border-[#1e2d4a] text-slate-300"
                }`}
              >
                {r.evaluation_mode} • F1 {(r.f1_score * 100).toFixed(1)}% ({r.sample_count} rows)
              </button>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
