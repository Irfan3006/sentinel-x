import React, { useCallback, useEffect, useState } from "react";
import { Shield, Search } from "lucide-react";
import api from "../services/api";
import type { DetectionItem } from "../types";
import { Card, DataSourceBadge, LabelBadge, SeverityBadge } from "../components/StatusBadges";

export default function DetectionCenterPage() {
  const [detections, setDetections] = useState<DetectionItem[]>([]);
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [search, setSearch] = useState("");
  const [msg, setMsg] = useState("");

  const loadDetections = useCallback(async () => {
    const res = await api.get<{ total: number; items: DetectionItem[] }>("/detections", {
      params: {
        severity: severity || undefined,
        attack_category: category || undefined,
        search: search || undefined,
      },
    });
    setDetections(res.data.items);
  }, [severity, category, search]);

  useEffect(() => {
    loadDetections();
  }, [loadDetections]);

  const handleReview = async (id: string, status: string) => {
    await api.post(`/detections/${id}/review`, { investigation_status: status });
    await loadDetections();
  };

  const handleProposeDefense = async (d: DetectionItem) => {
    await api.post("/defense/proposals", {
      target_ip: d.src_ip,
      reason: `Detection ${d.attack_category}: ${d.summary.slice(0, 140)}`,
      severity: d.severity,
      action_type: d.attack_category === "DOS" || d.attack_category === "DDOS" ? "DROP_PACKET" : "BLOCK_IP",
      target_port: d.dst_port,
      protocol: d.protocol,
      detection_event_id: d.id,
    });
    setMsg(`Created Defense proposal to mitigate ${d.src_ip} (awaiting admin approval).`);
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Detection Center</h1>
        <p className="text-xs text-slate-400">
          Hybrid Suricata, heuristic signature, and ML anomaly detections with evidence and triage workflow
        </p>
      </div>

      {msg && <div className="p-3 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-xs text-cyan-300">{msg}</div>}

      <Card>
        <div className="flex flex-wrap gap-2.5 mb-4">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search IP or evidence..."
              className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
            />
          </div>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
          >
            <option value="">All Severities</option>
            {["LOW", "MEDIUM", "HIGH", "CRITICAL"].map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
          >
            <option value="">All Attack Categories</option>
            {["DOS", "DDOS", "PORT_SCAN", "BRUTE_FORCE", "BOTNET", "WEB_ATTACK", "UNKNOWN"].map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1e2d4a] text-slate-400">
                <th className="py-2 pr-3">Category</th>
                <th className="py-2 pr-3">Source → Dest</th>
                <th className="py-2 pr-3">Conf.</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Source</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Evidence</th>
                <th className="py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60">
              {detections.length ? (
                detections.map((d) => (
                  <tr key={d.id} className="hover:bg-[#111c32]/40">
                    <td className="py-2 pr-3">
                      <LabelBadge label={d.attack_category} />
                    </td>
                    <td className="py-2 pr-3 font-mono text-[11px]">
                      {d.src_ip}:{d.src_port ?? "*"} → {d.dst_ip}:{d.dst_port ?? "*"}
                    </td>
                    <td className="py-2 pr-3 font-mono">{(d.confidence * 100).toFixed(0)}%</td>
                    <td className="py-2 pr-3">
                      <SeverityBadge severity={d.severity} />
                    </td>
                    <td className="py-2 pr-3">
                      <DataSourceBadge source={d.data_source} />
                    </td>
                    <td className="py-2 pr-3">
                      <select
                        value={d.investigation_status}
                        onChange={(e) => handleReview(d.id, e.target.value)}
                        className="px-2 py-1 rounded bg-[#060b14] border border-[#1e2d4a] text-[11px] font-mono"
                      >
                        {["OPEN", "INVESTIGATING", "CONFIRMED", "FALSE_POSITIVE", "RESOLVED"].map((st) => (
                          <option key={st} value={st}>
                            {st}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="py-2 pr-3 text-slate-300 max-w-xs truncate" title={d.summary}>
                      {d.summary}
                    </td>
                    <td className="py-2">
                      <button
                        onClick={() => handleProposeDefense(d)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-orange-500/15 hover:bg-orange-500/25 border border-orange-500/30 text-orange-300 text-[11px]"
                      >
                        <Shield className="w-3 h-3" /> Propose Block
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-500">
                    No detections found matching filters.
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
