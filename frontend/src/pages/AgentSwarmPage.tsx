import React, { useCallback, useEffect, useState } from "react";
import { Bot, Play, Power, RefreshCw, Zap } from "lucide-react";
import api from "../services/api";
import type { AgentItem, AgentLogItem, AgentTaskItem } from "../types";
import { AgentStatusBadge, Card } from "../components/StatusBadges";

export default function AgentSwarmPage() {
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [tasks, setTasks] = useState<AgentTaskItem[]>([]);
  const [logs, setLogs] = useState<AgentLogItem[]>([]);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");

  const loadData = useCallback(async () => {
    const [aRes, tRes, lRes] = await Promise.all([
      api.get<AgentItem[]>("/agents"),
      api.get<AgentTaskItem[]>("/agents/tasks"),
      api.get<AgentLogItem[]>("/agents/logs"),
    ]);
    setAgents(aRes.data);
    setTasks(tRes.data);
    setLogs(lRes.data);
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleRunSwarm = async () => {
    setBusy(true);
    setMsg("");
    try {
      await api.post("/agents/swarm/run", { generate_report: false });
      setMsg("LangGraph Multi-Agent Swarm pipeline executed successfully across all active agents.");
      await loadData();
    } finally {
      setBusy(false);
    }
  };

  const handleExecuteOne = async (agentId: string, name: string) => {
    setBusy(true);
    setMsg("");
    try {
      await api.post(`/agents/${agentId}/execute`, {});
      setMsg(`Executed ${name} task.`);
      await loadData();
    } finally {
      setBusy(false);
    }
  };

  const handleToggleAgent = async (agent: AgentItem) => {
    await api.patch(`/agents/${agent.id}`, { is_enabled: !agent.is_enabled });
    await loadData();
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-100">AI Multi-Agent Swarm Orchestrator</h1>
          <p className="text-xs text-slate-400">
            LangGraph event-driven swarm coordination with configurable worker concurrency and full audit trace
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={loadData}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#111c32] border border-[#1e2d4a] text-xs"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
          <button
            onClick={handleRunSwarm}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs disabled:opacity-50"
          >
            <Zap className="w-3.5 h-3.5" /> {busy ? "Executing Swarm..." : "Run Full LangGraph Swarm"}
          </button>
        </div>
      </div>

      {msg && <div className="p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-xs text-emerald-300">{msg}</div>}

      {/* Agent Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {agents.map((a) => (
          <Card key={a.id}>
            <div className="flex items-start justify-between gap-2 mb-2">
              <div className="flex items-center gap-2">
                <Bot className="w-4 h-4 text-cyan-400" />
                <span className="text-sm font-semibold text-slate-100">{a.name}</span>
              </div>
              <AgentStatusBadge status={a.status} />
            </div>
            <p className="text-xs text-slate-400 mb-3">{a.role}</p>
            <div className="grid grid-cols-2 gap-2 text-[11px] bg-[#060b14] p-2.5 rounded-lg border border-[#1e2d4a] mb-3 font-mono">
              <div>
                <span className="text-slate-500">Executions:</span> {a.total_executions}
              </div>
              <div>
                <span className="text-slate-500">Duration:</span>{" "}
                {a.last_duration_ms != null ? `${a.last_duration_ms}ms` : "-"}
              </div>
              <div>
                <span className="text-slate-500">Workers:</span> {a.worker_concurrency}
              </div>
              <div>
                <span className="text-slate-500">Last Status:</span>{" "}
                {a.last_success == null ? "-" : a.last_success ? "OK" : "ERR"}
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => handleExecuteOne(a.id, a.name)}
                disabled={busy || !a.is_enabled}
                className="flex-1 inline-flex items-center justify-center gap-1 py-1.5 px-2.5 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/30 text-cyan-300 text-xs disabled:opacity-40"
              >
                <Play className="w-3 h-3" /> Execute Agent
              </button>
              <button
                onClick={() => handleToggleAgent(a)}
                className="inline-flex items-center gap-1 py-1.5 px-2.5 rounded bg-[#111c32] hover:bg-[#1a2946] border border-[#1e2d4a] text-xs text-slate-300"
                title="Enable / Disable agent"
              >
                <Power className="w-3 h-3" /> {a.is_enabled ? "Disable" : "Enable"}
              </button>
            </div>
          </Card>
        ))}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <Card title="Task Execution History" subtitle="Tracked LangGraph node executions">
          <div className="overflow-x-auto max-h-80">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-[#0c1424] border-b border-[#1e2d4a] text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Task Type</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Duration</th>
                  <th className="py-2">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e2d4a]/60 font-mono text-[11px]">
                {tasks.map((t) => (
                  <tr key={t.id}>
                    <td className="py-1.5 pr-3 text-slate-200">{t.task_type}</td>
                    <td className="py-1.5 pr-3">
                      <AgentStatusBadge status={t.status} />
                    </td>
                    <td className="py-1.5 pr-3">{t.duration_ms != null ? `${t.duration_ms}ms` : "-"}</td>
                    <td className="py-1.5 text-slate-400">
                      {t.started_at ? new Date(t.started_at).toLocaleTimeString() : "-"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title="Agent Communication & Execution Logs" subtitle="Inter-agent handoffs and orchestrator events">
          <div className="space-y-2 max-h-80 overflow-y-auto font-mono text-[11px]">
            {logs.map((l) => (
              <div key={l.id} className="p-2 rounded bg-[#060b14] border border-[#1e2d4a]">
                <div className="flex items-center justify-between text-[10px] text-slate-400 mb-0.5">
                  <span className="text-cyan-300">
                    {l.source_agent}
                    {l.target_agent ? ` → ${l.target_agent}` : ""}
                  </span>
                  <span>{new Date(l.logged_at).toLocaleTimeString()}</span>
                </div>
                <div className="text-slate-200">{l.message}</div>
              </div>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
