import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Bot,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Wifi,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import api from "../services/api";
import type { OverviewResponse } from "../types";
import {
  Card,
  DataSourceBadge,
  ModuleStatusBadge,
  SeverityBadge,
} from "../components/StatusBadges";

const CHART_COLORS = ["#06b6d4", "#f97316", "#ef4444", "#eab308", "#a855f7", "#10b981", "#3b82f6", "#64748b"];

export default function OverviewPage({ liveTick }: { liveTick: number }) {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [selectedSession, setSelectedSession] = useState<string>("");

  const loadOverview = useCallback(async () => {
    try {
      const res = await api.get<OverviewResponse>("/monitoring/overview", {
        params: selectedSession ? { session_id: selectedSession } : undefined,
      });
      setData(res.data);
    } finally {
      setLoading(false);
    }
  }, [selectedSession]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview, liveTick]);

  if (loading && !data) {
    return <div className="text-sm text-slate-400">Loading SOC telemetry overview...</div>;
  }

  const kpis = data?.kpis;
  const charts = data?.charts;

  const kpiCards = [
    { label: "Total Packets", value: kpis?.total_packets ?? 0, icon: Wifi, color: "text-cyan-400" },
    { label: "Network Flows", value: kpis?.total_flows ?? 0, icon: Activity, color: "text-indigo-400" },
    { label: "Normal Traffic", value: kpis?.normal_traffic ?? 0, icon: ShieldCheck, color: "text-emerald-400" },
    { label: "Malicious Traffic", value: kpis?.malicious_traffic ?? 0, icon: ShieldAlert, color: "text-rose-400" },
    { label: "Active Alerts", value: kpis?.active_alerts ?? 0, icon: ShieldAlert, color: "text-orange-400" },
    { label: "Blocked / Mitigated IPs", value: kpis?.blocked_ips ?? 0, icon: ShieldBan, color: "text-amber-400" },
    {
      label: "Active Swarm Agents",
      value: `${kpis?.active_agents ?? 0}/${kpis?.total_agents ?? 6}`,
      icon: Bot,
      color: "text-cyan-300",
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-100">SOC Security Overview</h1>
          <p className="text-xs text-slate-400">
            Real-time network telemetry, multi-agent threat detection, and subsystem operational transparency
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={selectedSession}
            onChange={(e) => setSelectedSession(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-[#0c1424] border border-[#1e2d4a] text-xs text-slate-200"
          >
            <option value="">All Telemetry Sessions</option>
            {data?.recent_sessions.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.data_source})
              </option>
            ))}
          </select>
          <button
            onClick={loadOverview}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#111c32] hover:bg-[#1a2946] border border-[#1e2d4a] text-xs text-slate-200"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-3">
        {kpiCards.map(({ label, value, icon: Icon, color }) => (
          <div key={label} className="bg-[#0c1424] border border-[#1e2d4a] rounded-xl p-3.5">
            <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
              <span>{label}</span>
              <Icon className={`w-4 h-4 ${color}`} />
            </div>
            <div className="text-xl font-bold font-mono text-slate-100">{value}</div>
          </div>
        ))}
      </div>

      {/* Charts Row 1 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card title="Traffic Volume Over Time" subtitle="Benign vs Malicious flow timeline" className="lg:col-span-2">
          <div className="h-64">
            {charts?.timeline?.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={charts.timeline}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2d4a" />
                  <XAxis dataKey="time" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} />
                  <Tooltip contentStyle={{ backgroundColor: "#0c1424", borderColor: "#1e2d4a", fontSize: 12 }} />
                  <Area type="monotone" dataKey="benign" stroke="#10b981" fill="#10b981" fillOpacity={0.2} name="Benign" />
                  <Area type="monotone" dataKey="malicious" stroke="#ef4444" fill="#ef4444" fillOpacity={0.25} name="Malicious" />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No traffic captured yet. Start Live Capture or analyze a PCAP / CSV dataset.
              </div>
            )}
          </div>
        </Card>

        <Card title="Benign vs Malicious Split" subtitle="Classified flow proportions">
          <div className="h-64">
            {(kpis?.total_flows ?? 0) > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={charts?.benign_vs_malicious || []}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={45}
                    outerRadius={78}
                    label
                  >
                    <Cell fill="#10b981" />
                    <Cell fill="#ef4444" />
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: "#0c1424", borderColor: "#1e2d4a", fontSize: 12 }} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">No flow telemetry yet</div>
            )}
          </div>
        </Card>
      </div>

      {/* Charts Row 2 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card title="Attack Category Distribution">
          <div className="h-56">
            {charts?.attack_distribution?.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.attack_distribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2d4a" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={11} />
                  <Tooltip contentStyle={{ backgroundColor: "#0c1424", borderColor: "#1e2d4a", fontSize: 12 }} />
                  <Bar dataKey="value" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">No categorized flows yet</div>
            )}
          </div>
        </Card>

        <Card title="Protocol Distribution">
          <div className="h-56">
            {charts?.protocol_distribution?.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={charts.protocol_distribution} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={72} label>
                    {charts.protocol_distribution.map((_, idx) => (
                      <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: "#0c1424", borderColor: "#1e2d4a", fontSize: 12 }} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">No protocol statistics yet</div>
            )}
          </div>
        </Card>

        <Card title="Severity Distribution">
          <div className="h-56">
            {charts?.severity_distribution?.some((s) => s.value > 0) ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.severity_distribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2d4a" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} />
                  <Tooltip contentStyle={{ backgroundColor: "#0c1424", borderColor: "#1e2d4a", fontSize: 12 }} />
                  <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                    <Cell fill="#22c55e" />
                    <Cell fill="#eab308" />
                    <Cell fill="#f97316" />
                    <Cell fill="#ef4444" />
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">No detection alerts yet</div>
            )}
          </div>
        </Card>
      </div>

      {/* Bottom Row: Recent Incidents & Module Health */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <Card title="Recent Security Incidents" subtitle="Latest correlated detections" className="xl:col-span-2">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#1e2d4a] text-slate-400">
                  <th className="py-2 pr-3">Category</th>
                  <th className="py-2 pr-3">Source → Target</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Conf.</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e2d4a]/60">
                {data?.recent_incidents?.length ? (
                  data.recent_incidents.map((inc) => (
                    <tr key={inc.id} className="hover:bg-[#111c32]/50">
                      <td className="py-2 pr-3 font-mono font-semibold text-rose-300">{inc.attack_category}</td>
                      <td className="py-2 pr-3 font-mono text-slate-300">
                        {inc.src_ip} → {inc.dst_ip}
                      </td>
                      <td className="py-2 pr-3">
                        <SeverityBadge severity={inc.severity} />
                      </td>
                      <td className="py-2 pr-3 font-mono">{(inc.confidence * 100).toFixed(0)}%</td>
                      <td className="py-2 pr-3">
                        <DataSourceBadge source={inc.data_source} />
                      </td>
                      <td className="py-2 text-slate-300 max-w-xs truncate">{inc.summary}</td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={6} className="py-6 text-center text-slate-500">
                      No incidents detected yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title="Platform Operational Status" subtitle="Honest subsystem capability audit">
          <div className="space-y-2.5">
            {data?.module_statuses &&
              Object.entries(data.module_statuses).map(([key, val]) => (
                <div key={key} className="p-2.5 rounded-lg bg-[#060b14] border border-[#1e2d4a]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium capitalize text-slate-200">{key.replace(/_/g, " ")}</span>
                    <ModuleStatusBadge status={val.status} />
                  </div>
                  <p className="text-[11px] text-slate-400 mt-1">{val.detail}</p>
                </div>
              ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
