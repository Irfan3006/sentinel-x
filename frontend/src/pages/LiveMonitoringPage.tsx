import React, { useCallback, useEffect, useState } from "react";
import { Play, Radio, Search, Square } from "lucide-react";
import api from "../services/api";
import type { NetworkInterfaceItem, PacketItem } from "../types";
import { Card, DataSourceBadge, LabelBadge, SeverityBadge } from "../components/StatusBadges";

export default function LiveMonitoringPage({
  livePackets,
  captureRunning,
  onStatusChange,
}: {
  livePackets: PacketItem[];
  captureRunning: boolean;
  onStatusChange: () => void;
}) {
  const [interfaces, setInterfaces] = useState<NetworkInterfaceItem[]>([]);
  const [selectedIface, setSelectedIface] = useState("");
  const [bpfFilter, setBpfFilter] = useState("");
  const [packets, setPackets] = useState<PacketItem[]>([]);
  const [search, setSearch] = useState("");
  const [protocol, setProtocol] = useState("");
  const [severity, setSeverity] = useState("");
  const [suspiciousOnly, setSuspiciousOnly] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const loadInterfaces = useCallback(async () => {
    const res = await api.get<NetworkInterfaceItem[]>("/monitoring/interfaces");
    setInterfaces(res.data);
    if (!selectedIface && res.data.length > 0) {
      const preferred = res.data.find((i) => i.is_up && !i.is_loopback) || res.data[0];
      setSelectedIface(preferred.name);
    }
  }, [selectedIface]);

  const loadPackets = useCallback(async () => {
    const res = await api.get<{ total: number; items: PacketItem[] }>("/monitoring/traffic", {
      params: {
        limit: 120,
        search: search || undefined,
        protocol: protocol || undefined,
        severity: severity || undefined,
        suspicious_only: suspiciousOnly,
      },
    });
    setPackets(res.data.items);
  }, [search, protocol, severity, suspiciousOnly]);

  useEffect(() => {
    loadInterfaces();
    loadPackets();
  }, [loadInterfaces, loadPackets]);

  // Merge incoming WS live packets cleanly when no narrow filter hides them
  useEffect(() => {
    if (livePackets.length > 0) {
      loadPackets();
    }
  }, [livePackets, loadPackets]);

  const handleStart = async () => {
    setError("");
    setBusy(true);
    try {
      await api.post("/monitoring/start", {
        interface_name: selectedIface,
        bpf_filter: bpfFilter.trim() || null,
      });
      onStatusChange();
    } catch (err: unknown) {
      const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setError(detail || "Failed to start packet capture");
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setError("");
    setBusy(true);
    try {
      await api.post("/monitoring/stop");
      onStatusChange();
      await loadPackets();
    } catch (err: unknown) {
      const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setError(detail || "Failed to stop packet capture");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Live Network Traffic Monitoring</h1>
        <p className="text-xs text-slate-400">
          Real-time Scapy + Npcap packet capture on authorized interfaces with WebSocket streaming
        </p>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-rose-500/15 border border-rose-500/30 text-xs text-rose-300">{error}</div>
      )}

      <Card title="Interface & Capture Control" subtitle="Select an authorized OS network interface">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div className="md:col-span-2">
            <label className="block text-xs text-slate-400 mb-1">Network Interface</label>
            <select
              value={selectedIface}
              onChange={(e) => setSelectedIface(e.target.value)}
              disabled={captureRunning}
              className="w-full px-3 py-2 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs text-slate-100"
            >
              {interfaces.map((iface) => (
                <option key={iface.id} value={iface.name}>
                  {iface.name} — {iface.ip_address || "No IPv4"} ({iface.is_up ? "UP" : "DOWN"})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">BPF Filter (Optional)</label>
            <input
              type="text"
              value={bpfFilter}
              onChange={(e) => setBpfFilter(e.target.value)}
              disabled={captureRunning}
              placeholder="e.g. tcp or port 443"
              className="w-full px-3 py-2 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs text-slate-100"
            />
          </div>
          <div className="flex gap-2">
            {!captureRunning ? (
              <button
                onClick={handleStart}
                disabled={busy || !selectedIface}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5" /> Start Live Capture
              </button>
            ) : (
              <button
                onClick={handleStop}
                disabled={busy}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-rose-500 hover:bg-rose-400 text-white font-semibold text-xs disabled:opacity-50"
              >
                <Square className="w-3.5 h-3.5" /> Stop Capture
              </button>
            )}
          </div>
        </div>
      </Card>

      <Card
        title="Live Packet Stream & Traffic Logs"
        subtitle="Filter captured packet metadata (payload inspection remains disabled by default)"
        action={
          <div className="flex items-center gap-2 text-xs text-cyan-300 font-mono">
            <Radio className={`w-3.5 h-3.5 ${captureRunning ? "animate-pulse text-emerald-400" : ""}`} />
            {packets.length} packets shown
          </div>
        }
      >
        <div className="flex flex-wrap items-center gap-2.5 mb-4">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search IP, protocol, info summary..."
              className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs text-slate-100"
            />
          </div>
          <select
            value={protocol}
            onChange={(e) => setProtocol(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs text-slate-200"
          >
            <option value="">All Protocols</option>
            {["TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS"].map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs text-slate-200"
          >
            <option value="">All Severities</option>
            {["LOW", "MEDIUM", "HIGH", "CRITICAL"].map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={suspiciousOnly}
              onChange={(e) => setSuspiciousOnly(e.target.checked)}
              className="rounded border-slate-600"
            />
            Suspicious only
          </label>
        </div>

        <div className="overflow-x-auto max-h-[520px]">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-[#0c1424] border-b border-[#1e2d4a] text-slate-400">
              <tr>
                <th className="py-2 pr-3">Time (UTC)</th>
                <th className="py-2 pr-3">Source</th>
                <th className="py-2 pr-3">Destination</th>
                <th className="py-2 pr-3">Proto</th>
                <th className="py-2 pr-3">Len</th>
                <th className="py-2 pr-3">Class</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Source Tag</th>
                <th className="py-2">Info</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60 font-mono text-[11px]">
              {packets.length ? (
                packets.map((p) => (
                  <tr key={p.id} className={p.is_suspicious ? "bg-rose-500/5 hover:bg-rose-500/10" : "hover:bg-[#111c32]/40"}>
                    <td className="py-1.5 pr-3 text-slate-400">{new Date(p.timestamp).toLocaleTimeString()}</td>
                    <td className="py-1.5 pr-3 text-slate-200">
                      {p.src_ip}:{p.src_port ?? "*"}
                    </td>
                    <td className="py-1.5 pr-3 text-slate-200">
                      {p.dst_ip}:{p.dst_port ?? "*"}
                    </td>
                    <td className="py-1.5 pr-3 text-cyan-300">{p.protocol}</td>
                    <td className="py-1.5 pr-3">{p.length}B</td>
                    <td className="py-1.5 pr-3">
                      <LabelBadge label={p.predicted_label} />
                    </td>
                    <td className="py-1.5 pr-3">
                      <SeverityBadge severity={p.severity} />
                    </td>
                    <td className="py-1.5 pr-3">
                      <DataSourceBadge source={p.data_source} />
                    </td>
                    <td className="py-1.5 text-slate-400 truncate max-w-xs">{p.info_summary}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={9} className="py-8 text-center text-slate-500 font-sans">
                    No packets match current filters. Start Live Capture or analyze a PCAP file.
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
