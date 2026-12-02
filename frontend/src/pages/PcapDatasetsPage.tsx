import React, { useCallback, useEffect, useState } from "react";
import { Database, FileUp, FlaskConical, Play, RefreshCw } from "lucide-react";
import api from "../services/api";
import type { CaptureSession, DetectionItem, FlowItem } from "../types";
import { Card, DataSourceBadge, LabelBadge, SeverityBadge } from "../components/StatusBadges";

export default function PcapDatasetsPage() {
  const [sessions, setSessions] = useState<CaptureSession[]>([]);
  const [samples, setSamples] = useState<Array<{ filename: string; type: string; size_bytes: number }>>([]);
  const [selectedSession, setSelectedSession] = useState<string>("");
  const [results, setResults] = useState<{ session: CaptureSession; flows: FlowItem[]; detections: DetectionItem[] } | null>(null);
  const [pcapFile, setPcapFile] = useState<File | null>(null);
  const [csvFile, setCsvFile] = useState<File | null>(null);
  const [csvUploadInfo, setCsvUploadInfo] = useState<{
    session_id: string;
    filename: string;
    columns: string[];
    suggested_preset: string;
    preview_rows: Array<Record<string, unknown>>;
  } | null>(null);
  const [csvPreset, setCsvPreset] = useState("auto");
  const [customMap, setCustomMap] = useState<Record<string, string>>({});
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const loadSessions = useCallback(async () => {
    const [sessRes, sampRes] = await Promise.all([
      api.get<CaptureSession[]>("/pcap/sessions"),
      api.get<Array<{ filename: string; type: string; size_bytes: number }>>("/datasets/samples"),
    ]);
    setSessions(sessRes.data);
    setSamples(sampRes.data);
  }, []);

  const loadSessionResults = useCallback(async (sessionId: string) => {
    if (!sessionId) return;
    const res = await api.get<{ session: CaptureSession; flows: FlowItem[]; detections: DetectionItem[] }>(
      `/pcap/${sessionId}/results`
    );
    setResults(res.data);
  }, []);

  useEffect(() => {
    loadSessions();
  }, [loadSessions]);

  useEffect(() => {
    if (selectedSession) {
      loadSessionResults(selectedSession);
    }
  }, [selectedSession, loadSessionResults]);

  const handlePcapUploadAndAnalyze = async () => {
    if (!pcapFile) return;
    setError("");
    setMessage("");
    setBusy(true);
    try {
      const fd = new FormData();
      fd.append("file", pcapFile);
      const upRes = await api.post<{ session_id: string }>("/pcap/upload", fd);
      const sid = upRes.data.session_id;
      await api.post("/pcap/analyze", { session_id: sid });
      setMessage(`PCAP uploaded and queued for analysis (Session ${sid.slice(0, 8)}).`);
      setSelectedSession(sid);

      // Poll status briefly until completion
      for (let i = 0; i < 15; i++) {
        await new Promise((r) => setTimeout(r, 700));
        const st = await api.get<{ status: string; progress_pct: number }>(`/pcap/${sid}/status`);
        if (st.data.status === "COMPLETED" || st.data.status === "FAILED") break;
      }
      await loadSessions();
      await loadSessionResults(sid);
    } catch (err: unknown) {
      const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setError(detail || "PCAP analysis failed");
    } finally {
      setBusy(false);
    }
  };

  const handleCsvUpload = async () => {
    if (!csvFile) return;
    setError("");
    setMessage("");
    setBusy(true);
    try {
      const fd = new FormData();
      fd.append("file", csvFile);
      const res = await api.post("/datasets/upload", fd);
      setCsvUploadInfo(res.data);
      setCsvPreset(res.data.suggested_preset || "auto");
      setCustomMap({});
      setMessage(`Dataset '${res.data.filename}' uploaded (${res.data.columns.length} columns detected). Configure mapping and click Analyze Dataset.`);
    } catch (err: unknown) {
      const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setError(detail || "CSV upload failed");
    } finally {
      setBusy(false);
    }
  };

  const handleCsvAnalyze = async () => {
    if (!csvUploadInfo) return;
    setError("");
    setBusy(true);
    try {
      const res = await api.post("/datasets/analyze", {
        session_id: csvUploadInfo.session_id,
        preset: csvPreset,
        column_mapping: Object.keys(customMap).length > 0 ? customMap : undefined,
      });
      setMessage(
        `Dataset analyzed using preset '${res.data.preset_used}': ${res.data.flows_imported} flows imported and ${res.data.ground_truth_labels_stored} ground-truth labels stored separately.`
      );
      setSelectedSession(csvUploadInfo.session_id);
      setCsvUploadInfo(null);
      await loadSessions();
      await loadSessionResults(res.data.session_id);
    } catch (err: unknown) {
      const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setError(detail || "Dataset analysis failed");
    } finally {
      setBusy(false);
    }
  };

  const handleLoadLabSample = async (filename: string) => {
    setError("");
    setMessage("");
    setBusy(true);
    try {
      const res = await api.post<{ session_id: string }>("/datasets/samples/load", { sample_filename: filename });
      setMessage(`Loaded lab sample '${filename}' tagged explicitly as SIMULATED_LAB_SAMPLE.`);
      setSelectedSession(res.data.session_id);
      await loadSessions();
      await loadSessionResults(res.data.session_id);
    } catch (err: unknown) {
      const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setError(detail || "Failed loading lab sample");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">PCAP & Dataset Analyzer</h1>
        <p className="text-xs text-slate-400">
          Offline .pcap/.pcapng inspection, CIC-IDS2017 / UNSW-NB15 CSV dataset mapping, and isolated lab sample evaluation
        </p>
      </div>

      {message && <div className="p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-xs text-emerald-300">{message}</div>}
      {error && <div className="p-3 rounded-lg bg-rose-500/15 border border-rose-500/30 text-xs text-rose-300">{error}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card title="1. Upload & Analyze PCAP" subtitle="Supports .pcap, .pcapng, .cap via Scapy">
          <div className="space-y-3">
            <input
              type="file"
              accept=".pcap,.pcapng,.cap"
              onChange={(e) => setPcapFile(e.target.files?.[0] || null)}
              className="block w-full text-xs text-slate-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:bg-[#111c32] file:text-cyan-300 hover:file:bg-[#192948]"
            />
            <button
              onClick={handlePcapUploadAndAnalyze}
              disabled={!pcapFile || busy}
              className="w-full py-2 px-3 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs inline-flex items-center justify-center gap-1.5 disabled:opacity-50"
            >
              <FileUp className="w-3.5 h-3.5" /> {busy ? "Processing..." : "Upload & Analyze PCAP"}
            </button>
          </div>
        </Card>

        <Card title="2. CSV Dataset Import" subtitle="CIC-IDS2017, UNSW-NB15, or custom column mapping">
          <div className="space-y-3">
            <input
              type="file"
              accept=".csv"
              onChange={(e) => setCsvFile(e.target.files?.[0] || null)}
              className="block w-full text-xs text-slate-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:bg-[#111c32] file:text-purple-300 hover:file:bg-[#192948]"
            />
            <button
              onClick={handleCsvUpload}
              disabled={!csvFile || busy}
              className="w-full py-2 px-3 rounded-lg bg-indigo-500 hover:bg-indigo-400 text-white font-semibold text-xs inline-flex items-center justify-center gap-1.5 disabled:opacity-50"
            >
              <Database className="w-3.5 h-3.5" /> Upload CSV & Detect Schema
            </button>
          </div>
        </Card>

        <Card title="3. Authorized Lab Samples" subtitle="Explicitly labeled SIMULATED_LAB_SAMPLE">
          <div className="space-y-2">
            {samples.length ? (
              samples.map((s) => (
                <div key={s.filename} className="flex items-center justify-between p-2 rounded-lg bg-[#060b14] border border-[#1e2d4a]">
                  <div className="min-w-0">
                    <div className="text-xs font-mono text-slate-200 truncate">{s.filename}</div>
                    <div className="text-[10px] text-slate-400">{(s.size_bytes / 1024).toFixed(1)} KB</div>
                  </div>
                  <button
                    onClick={() => handleLoadLabSample(s.filename)}
                    disabled={busy}
                    className="px-2.5 py-1 rounded bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/30 text-amber-300 text-[11px] font-medium inline-flex items-center gap-1"
                  >
                    <FlaskConical className="w-3 h-3" /> Load
                  </button>
                </div>
              ))
            ) : (
              <div className="text-xs text-slate-500">No sample files found in data/samples/.</div>
            )}
          </div>
        </Card>
      </div>

      {csvUploadInfo && (
        <Card title={`Configure CSV Mapping: ${csvUploadInfo.filename}`} subtitle="Select preset or override canonical column mappings">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3 mb-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Dataset Schema Preset</label>
              <select
                value={csvPreset}
                onChange={(e) => setCsvPreset(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
              >
                <option value="auto">Auto-Detect ({csvUploadInfo.suggested_preset})</option>
                <option value="cic_ids2017">CIC-IDS2017</option>
                <option value="unsw_nb15">UNSW-NB15</option>
                <option value="sentinel_standard">Sentinel Standard CSV</option>
              </select>
            </div>
            {["src_ip", "dst_ip", "dst_port", "label"].map((field) => (
              <div key={field}>
                <label className="block text-xs text-slate-400 mb-1">Override `{field}` column</label>
                <select
                  value={customMap[field] || ""}
                  onChange={(e) => setCustomMap((prev) => ({ ...prev, [field]: e.target.value }))}
                  className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
                >
                  <option value="">Use preset default</option>
                  {csvUploadInfo.columns.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              </div>
            ))}
          </div>
          <button
            onClick={handleCsvAnalyze}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs"
          >
            <Play className="w-3.5 h-3.5" /> Run Dataset Analysis & Extract Ground Truth
          </button>
        </Card>
      )}

      {/* Sessions List */}
      <Card
        title="Analysis & Capture Sessions"
        action={
          <button onClick={loadSessions} className="inline-flex items-center gap-1 text-xs text-cyan-300">
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        }
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1e2d4a] text-slate-400">
                <th className="py-2 pr-3">Session</th>
                <th className="py-2 pr-3">Data Source</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Progress</th>
                <th className="py-2 pr-3">Packets / Flows</th>
                <th className="py-2 pr-3">Malicious</th>
                <th className="py-2">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60">
              {sessions.map((s) => (
                <tr key={s.id} className={selectedSession === s.id ? "bg-cyan-500/10" : "hover:bg-[#111c32]/40"}>
                  <td className="py-2 pr-3 font-medium text-slate-200">{s.name}</td>
                  <td className="py-2 pr-3">
                    <DataSourceBadge source={s.data_source} />
                  </td>
                  <td className="py-2 pr-3 font-mono text-xs">{s.status}</td>
                  <td className="py-2 pr-3 font-mono">{(s.progress_pct ?? 100).toFixed(0)}%</td>
                  <td className="py-2 pr-3 font-mono">
                    {s.total_packets} / {s.total_flows}
                  </td>
                  <td className="py-2 pr-3 font-mono text-rose-300">{s.malicious_count}</td>
                  <td className="py-2">
                    <button
                      onClick={() => setSelectedSession(s.id)}
                      className="px-2.5 py-1 rounded bg-[#111c32] hover:bg-[#1c2c4c] border border-[#1e2d4a] text-[11px]"
                    >
                      View Results
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {results && (
        <Card
          title={`Session Results: ${results.session.name}`}
          subtitle={`${results.flows.length} flows | ${results.detections.length} detections | Source: ${results.session.data_source}`}
        >
          <div className="overflow-x-auto max-h-96">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-[#0c1424] border-b border-[#1e2d4a] text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Src IP:Port</th>
                  <th className="py-2 pr-3">Dst IP:Port</th>
                  <th className="py-2 pr-3">Proto</th>
                  <th className="py-2 pr-3">Pkts</th>
                  <th className="py-2 pr-3">PPS</th>
                  <th className="py-2 pr-3">Label</th>
                  <th className="py-2 pr-3">Conf.</th>
                  <th className="py-2">Severity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e2d4a]/60 font-mono text-[11px]">
                {results.flows.map((f) => (
                  <tr key={f.id}>
                    <td className="py-1.5 pr-3">
                      {f.src_ip}:{f.src_port}
                    </td>
                    <td className="py-1.5 pr-3">
                      {f.dst_ip}:{f.dst_port}
                    </td>
                    <td className="py-1.5 pr-3 text-cyan-300">{f.protocol}</td>
                    <td className="py-1.5 pr-3">{f.packet_count}</td>
                    <td className="py-1.5 pr-3">{f.packets_per_sec.toFixed(1)}</td>
                    <td className="py-1.5 pr-3">
                      <LabelBadge label={f.predicted_label} />
                    </td>
                    <td className="py-1.5 pr-3">{(f.confidence * 100).toFixed(0)}%</td>
                    <td className="py-1.5">
                      <SeverityBadge severity={f.severity} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
