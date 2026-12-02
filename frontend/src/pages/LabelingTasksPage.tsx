import React, { useCallback, useEffect, useState } from "react";
import { Download, Tag } from "lucide-react";
import api from "../services/api";
import type { LabelingTaskItem } from "../types";
import { Card, LabelBadge } from "../components/StatusBadges";

const LABELS = ["BENIGN", "DOS", "DDOS", "PORT_SCAN", "BRUTE_FORCE", "BOTNET", "WEB_ATTACK", "UNKNOWN"];

export default function LabelingTasksPage() {
  const [tasks, setTasks] = useState<LabelingTaskItem[]>([]);
  const [statusFilter, setStatusFilter] = useState("");
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [bulkLabel, setBulkLabel] = useState("BENIGN");
  const [msg, setMsg] = useState("");

  const loadTasks = useCallback(async () => {
    const res = await api.get<LabelingTaskItem[]>("/labeling/tasks", {
      params: { review_status: statusFilter || undefined },
    });
    setTasks(res.data);
  }, [statusFilter]);

  useEffect(() => {
    loadTasks();
  }, [loadTasks]);

  const handleSetGroundTruth = async (taskId: string, gtLabel: string) => {
    await api.patch(`/labeling/tasks/${taskId}`, {
      ground_truth_label: gtLabel,
      review_status: "COMPLETED",
    });
    setMsg("Stored human-verified ground-truth label separately from original prediction.");
    await loadTasks();
  };

  const handleBulkLabel = async () => {
    if (selectedIds.length === 0) return;
    await api.post("/labeling/bulk", {
      task_ids: selectedIds,
      ground_truth_label: bulkLabel,
      review_status: "COMPLETED",
    });
    setMsg(`Bulk labeled ${selectedIds.length} tasks as ${bulkLabel}.`);
    setSelectedIds([]);
    await loadTasks();
  };

  const handleExportCsv = async () => {
    const res = await api.get("/labeling/export", { responseType: "blob" });
    const url = window.URL.createObjectURL(new Blob([res.data]));
    const link = document.createElement("a");
    link.href = url;
    link.setAttribute("download", "sentinel_x_labeled_dataset.csv");
    document.body.appendChild(link);
    link.click();
    link.remove();
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Traffic Labeling & Ground-Truth Workflow</h1>
          <p className="text-xs text-slate-400">
            Human-in-the-loop label verification keeping predicted labels strictly separated from ground-truth records
          </p>
        </div>
        <button
          onClick={handleExportCsv}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#111c32] hover:bg-[#1a2946] border border-[#1e2d4a] text-xs text-cyan-300"
        >
          <Download className="w-3.5 h-3.5" /> Export Labeled Dataset (CSV)
        </button>
      </div>

      {msg && <div className="p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-xs text-emerald-300">{msg}</div>}

      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div className="flex items-center gap-2">
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
            >
              <option value="">All Review Statuses</option>
              {["PENDING", "PROCESSING", "COMPLETED", "NEEDS_REVIEW", "REJECTED"].map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-xs text-slate-400">{selectedIds.length} selected</span>
            <select
              value={bulkLabel}
              onChange={(e) => setBulkLabel(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
            >
              {LABELS.map((l) => (
                <option key={l} value={l}>
                  {l}
                </option>
              ))}
            </select>
            <button
              onClick={handleBulkLabel}
              disabled={selectedIds.length === 0}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs disabled:opacity-40"
            >
              <Tag className="w-3.5 h-3.5" /> Bulk Apply Ground Truth
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1e2d4a] text-slate-400">
                <th className="py-2 pr-2">
                  <input
                    type="checkbox"
                    checked={tasks.length > 0 && selectedIds.length === tasks.length}
                    onChange={(e) => setSelectedIds(e.target.checked ? tasks.map((t) => t.id) : [])}
                  />
                </th>
                <th className="py-2 pr-3">Flow</th>
                <th className="py-2 pr-3">Predicted Label</th>
                <th className="py-2 pr-3">Conf.</th>
                <th className="py-2 pr-3">Review Status</th>
                <th className="py-2 pr-3">Ground-Truth Label</th>
                <th className="py-2">Explanation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60">
              {tasks.length ? (
                tasks.map((t) => (
                  <tr key={t.id}>
                    <td className="py-2 pr-2">
                      <input
                        type="checkbox"
                        checked={selectedIds.includes(t.id)}
                        onChange={() => toggleSelect(t.id)}
                      />
                    </td>
                    <td className="py-2 pr-3 font-mono text-[11px]">
                      {String(t.features_snapshot.src_ip || "-")} → {String(t.features_snapshot.dst_ip || "-")}:
                      {String(t.features_snapshot.dst_port || "*")}
                    </td>
                    <td className="py-2 pr-3">
                      <LabelBadge label={t.predicted_label} />
                    </td>
                    <td className="py-2 pr-3 font-mono">{(t.confidence_score * 100).toFixed(0)}%</td>
                    <td className="py-2 pr-3 font-mono text-[11px]">{t.review_status}</td>
                    <td className="py-2 pr-3">
                      <select
                        value={t.ground_truth_label || ""}
                        onChange={(e) => e.target.value && handleSetGroundTruth(t.id, e.target.value)}
                        className="px-2 py-1 rounded bg-[#060b14] border border-[#1e2d4a] text-[11px] font-mono"
                      >
                        <option value="">-- Set Ground Truth --</option>
                        {LABELS.map((l) => (
                          <option key={l} value={l}>
                            {l}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="py-2 text-slate-300 max-w-md truncate" title={t.explanation}>
                      {t.explanation}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500">
                    No labeling tasks queued yet. Analyze traffic or run the Labeling Agent.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
