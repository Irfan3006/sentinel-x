import React from "react";

export function ModuleStatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    "REAL IMPLEMENTATION": "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    SIMULATION: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    "NOT CONFIGURED": "bg-slate-500/20 text-slate-300 border-slate-600/40",
    ERROR: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-[11px] font-mono font-medium rounded border ${styles[status] || styles["NOT CONFIGURED"]}`}>
      {status}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const styles: Record<string, string> = {
    LOW: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    MEDIUM: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    HIGH: "bg-orange-500/15 text-orange-300 border-orange-500/30",
    CRITICAL: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-[11px] font-mono font-semibold rounded border ${styles[severity] || styles.LOW}`}>
      {severity}
    </span>
  );
}

export function LabelBadge({ label }: { label: string }) {
  const isBenign = label === "BENIGN";
  const cls = isBenign
    ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
    : "bg-rose-500/15 text-rose-300 border-rose-500/30";
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-[11px] font-mono font-semibold rounded border ${cls}`}>
      {label}
    </span>
  );
}

export function DataSourceBadge({ source }: { source: string }) {
  const map: Record<string, string> = {
    LIVE_CAPTURE: "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",
    PCAP_FILE: "bg-indigo-500/15 text-indigo-300 border-indigo-500/30",
    DATASET_CSV: "bg-purple-500/15 text-purple-300 border-purple-500/30",
    SIMULATED_LAB_SAMPLE: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-[10px] font-mono rounded border ${map[source] || "bg-slate-700/40 text-slate-300 border-slate-600"}`}>
      {source}
    </span>
  );
}

export function AgentStatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    IDLE: "bg-slate-600/25 text-slate-300 border-slate-500/30",
    RUNNING: "bg-cyan-500/20 text-cyan-300 border-cyan-400/40 animate-pulse",
    COMPLETED: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    FAILED: "bg-rose-500/20 text-rose-300 border-rose-500/40",
    DISABLED: "bg-zinc-700/30 text-zinc-400 border-zinc-600/40",
  };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-[11px] font-mono font-semibold rounded border ${styles[status] || styles.IDLE}`}>
      {status}
    </span>
  );
}

export function Card({
  title,
  subtitle,
  action,
  children,
  className = "",
}: {
  title?: string;
  subtitle?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={`bg-[#0c1424] border border-[#1e2d4a] rounded-xl p-4 shadow-sm ${className}`}>
      {(title || action) && (
        <div className="flex items-start justify-between gap-4 mb-3">
          <div>
            {title && <h3 className="text-sm font-semibold text-slate-100 tracking-tight">{title}</h3>}
            {subtitle && <p className="text-xs text-slate-400 mt-0.5">{subtitle}</p>}
          </div>
          {action}
        </div>
      )}
      {children}
    </div>
  );
}
