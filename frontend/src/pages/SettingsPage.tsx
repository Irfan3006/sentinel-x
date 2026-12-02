import React, { useCallback, useEffect, useState } from "react";
import { Save } from "lucide-react";
import api from "../services/api";
import type { AuditLogItem, ModuleStatusEntry, SystemSettingItem } from "../types";
import { Card, ModuleStatusBadge } from "../components/StatusBadges";
import { useAuth } from "../hooks/useAuth";

export default function SettingsPage() {
  const { user } = useAuth();
  const isAdmin = user?.role?.name === "admin";
  const [settings, setSettings] = useState<SystemSettingItem[]>([]);
  const [modules, setModules] = useState<Record<string, ModuleStatusEntry>>({});
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [evePath, setEvePath] = useState("");
  const [eveResult, setEveResult] = useState<{ status: string; message: string } | null>(null);
  const [msg, setMsg] = useState("");

  const loadAll = useCallback(async () => {
    const [sRes, hRes, aRes] = await Promise.all([
      api.get<SystemSettingItem[]>("/settings"),
      api.get<{ modules: Record<string, ModuleStatusEntry> }>("/health"),
      api.get<AuditLogItem[]>("/audit-logs").catch(() => ({ data: [] as AuditLogItem[] })),
    ]);
    setSettings(sRes.data);
    setModules(hRes.data.modules);
    setAuditLogs(aRes.data);
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleSaveSetting = async (key: string, value: unknown) => {
    await api.patch("/settings", { key, value });
    setMsg(`Updated setting '${key}'.`);
    await loadAll();
  };

  const handleTestSuricata = async () => {
    const res = await api.post("/suricata/check", { eve_json_path: evePath });
    setEveResult({ status: res.data.status, message: res.data.message });
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">System Settings & Operational Health</h1>
        <p className="text-xs text-slate-400">
          Platform configuration, Suricata IDS integration verification, and security audit trail
        </p>
      </div>

      {msg && <div className="p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-xs text-emerald-300">{msg}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card title="Subsystem Operational Status" subtitle="Live capability verification">
          <div className="space-y-2.5">
            {Object.entries(modules).map(([k, v]) => (
              <div key={k} className="p-2.5 rounded-lg bg-[#060b14] border border-[#1e2d4a]">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold capitalize">{k.replace(/_/g, " ")}</span>
                  <ModuleStatusBadge status={v.status} />
                </div>
                <p className="text-[11px] text-slate-400 mt-1">{v.detail}</p>
              </div>
            ))}
          </div>
        </Card>

        <div className="space-y-4">
          <Card title="Platform Configuration" subtitle={isAdmin ? "Admin writable" : "Read-only (admin required)"}>
            <div className="space-y-3">
              {settings.map((s) => (
                <div key={s.id} className="p-2.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-xs font-mono text-cyan-300">{s.key}</div>
                    <div className="text-[11px] text-slate-400">{s.description}</div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {typeof s.value === "boolean" ? (
                      <button
                        disabled={!isAdmin}
                        onClick={() => handleSaveSetting(s.key, !s.value)}
                        className={`px-2.5 py-1 rounded text-xs font-mono border ${
                          s.value
                            ? "bg-emerald-500/15 border-emerald-500/30 text-emerald-300"
                            : "bg-slate-800 border-slate-700 text-slate-400"
                        }`}
                      >
                        {String(s.value)}
                      </button>
                    ) : (
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono text-xs text-slate-200 px-2 py-1 rounded bg-[#0c1424] border border-[#1e2d4a]">
                          {String(s.value ?? "-")}
                        </span>
                        {isAdmin && s.key === "firewall_backend" && (
                          <select
                            value={String(s.value)}
                            onChange={(e) => handleSaveSetting(s.key, e.target.value)}
                            className="px-2 py-1 rounded bg-[#0c1424] border border-[#1e2d4a] text-xs"
                          >
                            {["simulation", "ufw", "nftables", "iptables"].map((b) => (
                              <option key={b} value={b}>
                                {b}
                              </option>
                            ))}
                          </select>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </Card>

          <Card title="Suricata IDS Log Path Check" subtitle="Verify an existing Suricata eve.json alert log">
            <div className="flex gap-2">
              <input
                value={evePath}
                onChange={(e) => setEvePath(e.target.value)}
                placeholder="Path to eve.json (e.g. ./data/samples/lab_suricata_eve_sample.json)"
                className="flex-1 px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs font-mono"
              />
              <button
                onClick={handleTestSuricata}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-cyan-500 text-slate-950 font-semibold text-xs"
              >
                <Save className="w-3.5 h-3.5" /> Test Path
              </button>
            </div>
            {eveResult && (
              <div className="mt-2.5 flex items-center gap-2 text-xs">
                <ModuleStatusBadge status={eveResult.status} />
                <span className="text-slate-300">{eveResult.message}</span>
              </div>
            )}
          </Card>
        </div>
      </div>

      <Card title="Security Audit Logs">
        <div className="overflow-x-auto max-h-72">
          <table className="w-full text-left text-xs font-mono">
            <thead className="sticky top-0 bg-[#0c1424] border-b border-[#1e2d4a] text-slate-400">
              <tr>
                <th className="py-2 pr-3">Time</th>
                <th className="py-2 pr-3">User</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Resource</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60 text-[11px]">
              {auditLogs.map((l) => (
                <tr key={l.id}>
                  <td className="py-1.5 pr-3 text-slate-400">{new Date(l.created_at).toLocaleString()}</td>
                  <td className="py-1.5 pr-3 text-cyan-300">{l.username}</td>
                  <td className="py-1.5 pr-3">{l.action}</td>
                  <td className="py-1.5 pr-3">{l.resource_type}</td>
                  <td className="py-1.5 text-emerald-300">{l.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
