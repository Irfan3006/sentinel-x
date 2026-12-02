import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Check, Plus, RotateCcw, ShieldOff, X } from "lucide-react";
import api from "../services/api";
import type { DefenseActionItem, FirewallRuleItem } from "../types";
import { Card, SeverityBadge } from "../components/StatusBadges";
import { useAuth } from "../hooks/useAuth";

export default function DefenseCenterPage() {
  const { user } = useAuth();
  const isAdmin = user?.role?.name === "admin";
  const [rules, setRules] = useState<FirewallRuleItem[]>([]);
  const [actions, setActions] = useState<DefenseActionItem[]>([]);
  const [targetIp, setTargetIp] = useState("");
  const [actionType, setActionType] = useState("BLOCK_IP");
  const [ttlMinutes, setTtlMinutes] = useState(60);
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  const loadData = useCallback(async () => {
    const [rRes, aRes] = await Promise.all([
      api.get<FirewallRuleItem[]>("/defense/rules"),
      api.get<DefenseActionItem[]>("/defense/actions"),
    ]);
    setRules(rRes.data);
    setActions(aRes.data);
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handlePropose = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    setMsg("");
    try {
      await api.post("/defense/proposals", {
        target_ip: targetIp,
        action_type: actionType,
        ttl_minutes: ttlMinutes,
        reason: reason || "Analyst-initiated mitigation proposal",
      });
      setTargetIp("");
      setReason("");
      setMsg("Mitigation proposal submitted (PENDING_APPROVAL).");
      await loadData();
    } catch (e2: unknown) {
      setErr((e2 as { response?: { data?: { detail?: string } } })?.response?.data?.detail || "Invalid proposal");
    }
  };

  const handleDecision = async (endpoint: string, ruleId: string) => {
    setErr("");
    setMsg("");
    try {
      await api.post(`/defense/${endpoint}`, { rule_id: ruleId });
      setMsg(`Rule ${endpoint} completed.`);
      await loadData();
    } catch (e2: unknown) {
      setErr((e2 as { response?: { data?: { detail?: string } } })?.response?.data?.detail || "Operation failed");
    }
  };

  const handleRollbackAll = async () => {
    setErr("");
    const res = await api.post<{ rolled_back_count: number }>("/defense/rollback");
    setMsg(`Emergency rollback completed (${res.data.rolled_back_count} rule(s) reverted).`);
    await loadData();
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Controlled Defense Center</h1>
          <p className="text-xs text-slate-400">
            Approval-gated firewall mitigation supporting UFW, nftables, iptables, and Windows DRY-RUN simulation
          </p>
        </div>
        {isAdmin && (
          <button
            onClick={handleRollbackAll}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-300 text-xs font-semibold"
          >
            <RotateCcw className="w-3.5 h-3.5" /> Emergency Rollback All
          </button>
        )}
      </div>

      <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 flex items-start gap-2.5 text-xs text-amber-200">
        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
        <div>
          <strong>Safety Controls Active:</strong> All commands use validated, parameterized firewall templates (never shell-interpreted or LLM-generated commands). Default mode is <strong>DRY-RUN / SIMULATION</strong> and requires explicit administrator approval.
        </div>
      </div>

      {msg && <div className="p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-xs text-emerald-300">{msg}</div>}
      {err && <div className="p-3 rounded-lg bg-rose-500/15 border border-rose-500/30 text-xs text-rose-300">{err}</div>}

      <Card title="Propose Controlled Mitigation">
        <form onSubmit={handlePropose} className="grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Suspicious Source IP</label>
            <input
              value={targetIp}
              onChange={(e) => setTargetIp(e.target.value)}
              placeholder="e.g. 10.99.0.50"
              className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs font-mono"
              required
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Action Type</label>
            <select
              value={actionType}
              onChange={(e) => setActionType(e.target.value)}
              className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
            >
              <option value="BLOCK_IP">BLOCK_IP</option>
              <option value="DROP_PACKET">DROP_PACKET</option>
              <option value="TRAFFIC_FILTER">TRAFFIC_FILTER</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">TTL (Minutes)</label>
            <input
              type="number"
              min={1}
              max={43200}
              value={ttlMinutes}
              onChange={(e) => setTtlMinutes(Number(e.target.value))}
              className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs font-mono"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Justification</label>
            <input
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Port scan detected..."
              className="w-full px-3 py-1.5 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-xs"
            />
          </div>
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs"
          >
            <Plus className="w-3.5 h-3.5" /> Submit Proposal
          </button>
        </form>
      </Card>

      <Card title="Firewall Rules & Mitigation Proposals" subtitle="Approve, reject, or unblock rules with automatic TTL tracking">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1e2d4a] text-slate-400">
                <th className="py-2 pr-3">Target IP</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Driver / Mode</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Verification</th>
                <th className="py-2 pr-3">Command Preview</th>
                <th className="py-2">Admin Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60 font-mono text-[11px]">
              {rules.length ? (
                rules.map((r) => (
                  <tr key={r.id}>
                    <td className="py-2 pr-3 text-cyan-300">{r.target_ip}</td>
                    <td className="py-2 pr-3">{r.action_type}</td>
                    <td className="py-2 pr-3">
                      <SeverityBadge severity={r.severity} />
                    </td>
                    <td className="py-2 pr-3">
                      {r.backend_driver} ({r.is_dry_run ? "DRY-RUN" : "LIVE"})
                    </td>
                    <td className="py-2 pr-3">{r.status}</td>
                    <td className="py-2 pr-3 text-slate-300">{r.verification_status}</td>
                    <td className="py-2 pr-3 text-slate-400 max-w-xs truncate" title={r.command_preview}>
                      {r.command_preview}
                    </td>
                    <td className="py-2">
                      {isAdmin ? (
                        <div className="flex items-center gap-1.5">
                          {r.status === "PENDING_APPROVAL" && (
                            <>
                              <button
                                onClick={() => handleDecision("approve", r.id)}
                                className="p-1 rounded bg-emerald-500/20 text-emerald-300 hover:bg-emerald-500/30"
                                title="Approve & Execute"
                              >
                                <Check className="w-3.5 h-3.5" />
                              </button>
                              <button
                                onClick={() => handleDecision("reject", r.id)}
                                className="p-1 rounded bg-rose-500/20 text-rose-300 hover:bg-rose-500/30"
                                title="Reject"
                              >
                                <X className="w-3.5 h-3.5" />
                              </button>
                            </>
                          )}
                          {(r.status === "APPLIED" || r.status === "DRY_RUN") && (
                            <button
                              onClick={() => handleDecision("unblock", r.id)}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 text-[10px]"
                            >
                              <ShieldOff className="w-3 h-3" /> Unblock
                            </button>
                          )}
                        </div>
                      ) : (
                        <span className="text-slate-500 font-sans">Admin required</span>
                      )}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-500 font-sans">
                    No firewall rules proposed yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>

      <Card title="Defense Action Audit Log" subtitle="Immutable history of every firewall execution or dry-run">
        <div className="space-y-2 max-h-64 overflow-y-auto font-mono text-[11px]">
          {actions.map((a) => (
            <div key={a.id} className="p-2.5 rounded-lg bg-[#060b14] border border-[#1e2d4a]">
              <div className="flex items-center justify-between text-slate-400 mb-1">
                <span>
                  <strong className="text-cyan-300">{a.action_type}</strong> {a.target_ip} [{a.execution_status}]
                </span>
                <span>{new Date(a.executed_at).toLocaleString()}</span>
              </div>
              <div className="text-slate-300">{a.output_message}</div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
