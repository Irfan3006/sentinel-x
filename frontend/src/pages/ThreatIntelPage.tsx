import React, { useCallback, useEffect, useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import api from "../services/api";
import type { ThreatIntelItem } from "../types";
import { Card, SeverityBadge } from "../components/StatusBadges";

export default function ThreatIntelPage() {
  const [items, setItems] = useState<ThreatIntelItem[]>([]);
  const [indicator, setIndicator] = useState("");
  const [category, setCategory] = useState("PORT_SCAN");
  const [severity, setSeverity] = useState("HIGH");
  const [notes, setNotes] = useState("");

  const loadIntel = useCallback(async () => {
    const res = await api.get<ThreatIntelItem[]>("/threat-intel");
    setItems(res.data);
  }, []);

  useEffect(() => {
    loadIntel();
  }, [loadIntel]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!indicator.trim()) return;
    await api.post("/threat-intel", {
      indicator: indicator.trim(),
      indicator_type: "IP",
      threat_category: category,
      severity,
      confidence: 0.95,
      is_verified: true,
      notes,
    });
    setIndicator("");
    setNotes("");
    await loadIntel();
  };

  const handleDelete = async (id: string) => {
    await api.delete(`/threat-intel/${id}`);
    await loadIntel();
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Local Threat Intelligence</h1>
        <p className="text-xs text-slate-400">
          Verified local indicators & historical incident correlation (clearly separated from heuristic findings; external OSINT never fabricated)
        </p>
      </div>

      <Card title="Add Verified Local Threat Indicator">
        <form onSubmit={handleAdd} className="grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
          <div>
            <label className="block text-xs text-slate-400 mb-1">IP / Domain Indicator</label>
            <input
              value={indicator}
              onChange={(e) => setIndicator(e.target.value)}
              placeholder="e.g. 10.99.0.50"
              className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
              required
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Category</label>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
            >
              {["DOS", "DDOS", "PORT_SCAN", "BRUTE_FORCE", "BOTNET", "WEB_ATTACK"].map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Severity</label>
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
            >
              {["LOW", "MEDIUM", "HIGH", "CRITICAL"].map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Notes</label>
            <input
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Verified lab scanner..."
              className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
            />
          </div>
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs"
          >
            <Plus className="w-3.5 h-3.5" /> Add Verified Intel
          </button>
        </form>
      </Card>

      <Card title="Correlated Threat Indicators">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1e2d4a] text-slate-400">
                <th className="py-2 pr-3">Indicator</th>
                <th className="py-2 pr-3">Category</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Origin Classification</th>
                <th className="py-2 pr-3">Hits</th>
                <th className="py-2 pr-3">Notes</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60">
              {items.length ? (
                items.map((item) => (
                  <tr key={item.id}>
                    <td className="py-2 pr-3 font-mono text-cyan-300">{item.indicator}</td>
                    <td className="py-2 pr-3 font-mono">{item.threat_category}</td>
                    <td className="py-2 pr-3">
                      <SeverityBadge severity={item.severity} />
                    </td>
                    <td className="py-2 pr-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                          item.is_verified
                            ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                            : "bg-amber-500/15 text-amber-300 border-amber-500/30"
                        }`}
                      >
                        {item.intel_origin}
                      </span>
                    </td>
                    <td className="py-2 pr-3 font-mono">{item.hit_count}</td>
                    <td className="py-2 pr-3 text-slate-300 max-w-sm truncate">{item.notes}</td>
                    <td className="py-2">
                      <button
                        onClick={() => handleDelete(item.id)}
                        className="text-rose-400 hover:text-rose-300"
                        title="Delete indicator"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500">
                    No threat intelligence indicators recorded yet.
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
