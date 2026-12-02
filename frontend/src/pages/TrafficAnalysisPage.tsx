import React, { useCallback, useEffect, useState } from "react";
import { RefreshCw, Search } from "lucide-react";
import api from "../services/api";
import type { FlowItem } from "../types";
import { Card, DataSourceBadge, LabelBadge, SeverityBadge } from "../components/StatusBadges";

export default function TrafficAnalysisPage() {
  const [flows, setFlows] = useState<FlowItem[]>([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState("");
  const [protocol, setProtocol] = useState("");
  const [anomalyOnly, setAnomalyOnly] = useState(false);

  const loadFlows = useCallback(async () => {
    const res = await api.get<{ total: number; items: FlowItem[] }>("/monitoring/flows", {
      params: {
        limit: 150,
        search: search || undefined,
        protocol: protocol || undefined,
        is_anomaly: anomalyOnly ? true : undefined,
      },
    });
    setFlows(res.data.items);
    setTotal(res.data.total);
  }, [search, protocol, anomalyOnly]);

  useEffect(() => {
    loadFlows();
  }, [loadFlows]);

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Network Flow & Traffic Analysis</h1>
          <p className="text-xs text-slate-400">
            Aggregated 5-tuple flow telemetry, packet rates, TCP flag ratios, and anomaly scores ({total} total flows)
          </p>
        </div>
        <button
          onClick={loadFlows}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#111c32] border border-[#1e2d4a] text-xs"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      <Card>
        <div className="flex flex-wrap items-center gap-3 mb-4">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by Source or Destination IP..."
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
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-300">
            <input type="checkbox" checked={anomalyOnly} onChange={(e) => setAnomalyOnly(e.target.checked)} />
            Anomalies only
          </label>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1e2d4a] text-slate-400">
                <th className="py-2 pr-3">Source</th>
                <th className="py-2 pr-3">Destination</th>
                <th className="py-2 pr-3">Proto</th>
                <th className="py-2 pr-3">Pkts / Bytes</th>
                <th className="py-2 pr-3">PPS</th>
                <th className="py-2 pr-3">SYN / RST</th>
                <th className="py-2 pr-3">Uniq Ports</th>
                <th className="py-2 pr-3">Prediction</th>
                <th className="py-2 pr-3">Conf.</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2">Data Source</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60 font-mono text-[11px]">
              {flows.length ? (
                flows.map((f) => (
                  <tr key={f.id} className="hover:bg-[#111c32]/50">
                    <td className="py-2 pr-3">
                      {f.src_ip}:{f.src_port}
                    </td>
                    <td className="py-2 pr-3">
                      {f.dst_ip}:{f.dst_port}
                    </td>
                    <td className="py-2 pr-3 text-cyan-300">{f.protocol}</td>
                    <td className="py-2 pr-3">
                      {f.packet_count} / {f.byte_count}B
                    </td>
                    <td className="py-2 pr-3">{f.packets_per_sec.toFixed(1)}</td>
                    <td className="py-2 pr-3">
                      {f.syn_count} / {f.rst_count}
                    </td>
                    <td className="py-2 pr-3">{f.unique_dst_ports_by_src}</td>
                    <td className="py-2 pr-3">
                      <LabelBadge label={f.predicted_label} />
                    </td>
                    <td className="py-2 pr-3">{(f.confidence * 100).toFixed(0)}%</td>
                    <td className="py-2 pr-3">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="py-2">
                      <DataSourceBadge source={f.data_source} />
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={11} className="py-8 text-center text-slate-500 font-sans">
                    No flow records available yet.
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
