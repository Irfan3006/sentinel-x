import React, { useCallback, useEffect, useState } from "react";
import { Download, FilePlus2, FileText } from "lucide-react";
import api from "../services/api";
import type { CaptureSession, ReportItem } from "../types";
import { Card, DataSourceBadge } from "../components/StatusBadges";

export default function ReportsPage() {
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [sessions, setSessions] = useState<CaptureSession[]>([]);
  const [title, setTitle] = useState("SENTINEL-X Cybersecurity Incident Report");
  const [sessionId, setSessionId] = useState("");
  const [busy, setBusy] = useState(false);

  const loadData = useCallback(async () => {
    const [rRes, sRes] = await Promise.all([
      api.get<ReportItem[]>("/reports"),
      api.get<CaptureSession[]>("/pcap/sessions"),
    ]);
    setReports(rRes.data);
    setSessions(sRes.data);
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api.post("/reports/generate", {
        title,
        session_id: sessionId || null,
      });
      await loadData();
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadPdf = async (report: ReportItem) => {
    const res = await api.get(`/reports/${report.id}/download`, { responseType: "blob" });
    const url = window.URL.createObjectURL(new Blob([res.data], { type: "application/pdf" }));
    const link = document.createElement("a");
    link.href = url;
    link.setAttribute("download", `${report.report_code}.pdf`);
    document.body.appendChild(link);
    link.click();
    link.remove();
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Reporting Center & PDF Export</h1>
        <p className="text-xs text-slate-400">
          Generate multi-section ReportLab PDF cybersecurity incident reports with charts, confusion matrices, and defense audits
        </p>
      </div>

      <Card title="Generate New Incident Report">
        <form onSubmit={handleGenerate} className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div className="md:col-span-2">
            <label className="block text-xs text-slate-400 mb-1">Report Title</label>
            <input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
              required
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Telemetry Scope</label>
            <select
              value={sessionId}
              onChange={(e) => setSessionId(e.target.value)}
              className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
            >
              <option value="">All Platform Telemetry</option>
              {sessions.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
          </div>
          <button
            type="submit"
            disabled={busy}
            className="inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs disabled:opacity-50"
          >
            <FilePlus2 className="w-3.5 h-3.5" /> {busy ? "Generating PDF..." : "Generate PDF Report"}
          </button>
        </form>
      </Card>

      <Card title="Generated Report History">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1e2d4a] text-slate-400">
                <th className="py-2 pr-3">Report ID</th>
                <th className="py-2 pr-3">Title</th>
                <th className="py-2 pr-3">Source</th>
                <th className="py-2 pr-3">Packets / Flows</th>
                <th className="py-2 pr-3">Malicious</th>
                <th className="py-2 pr-3">Created (UTC)</th>
                <th className="py-2">Export</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60">
              {reports.length ? (
                reports.map((r) => (
                  <tr key={r.id}>
                    <td className="py-2 pr-3 font-mono text-cyan-300">{r.report_code}</td>
                    <td className="py-2 pr-3 font-medium text-slate-200">{r.title}</td>
                    <td className="py-2 pr-3">
                      <DataSourceBadge source={r.traffic_source} />
                    </td>
                    <td className="py-2 pr-3 font-mono">
                      {r.total_packets} / {r.total_flows}
                    </td>
                    <td className="py-2 pr-3 font-mono text-rose-300">{r.malicious_count}</td>
                    <td className="py-2 pr-3 font-mono text-slate-400">
                      {new Date(r.created_at).toLocaleString()}
                    </td>
                    <td className="py-2">
                      <button
                        onClick={() => handleDownloadPdf(r)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/30 text-emerald-300 text-[11px]"
                      >
                        <Download className="w-3 h-3" /> PDF
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500">
                    <FileText className="w-5 h-5 mx-auto mb-1 text-slate-600" />
                    No PDF reports generated yet.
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
