import React, { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  BarChart3,
  Bot,
  Database,
  FileSearch,
  FileText,
  Globe,
  LayoutDashboard,
  LogOut,
  Menu,
  Radio,
  Settings,
  Shield,
  ShieldAlert,
  Tag,
  X,
} from "lucide-react";
import { useAuth } from "../hooks/useAuth";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/live", label: "Live Monitoring", icon: Radio },
  { to: "/traffic", label: "Traffic Analysis", icon: Activity },
  { to: "/pcap", label: "PCAP & Datasets", icon: FileSearch },
  { to: "/agents", label: "AI Agent Swarm", icon: Bot },
  { to: "/detections", label: "Detection Center", icon: ShieldAlert },
  { to: "/threat-intel", label: "Threat Intelligence", icon: Globe },
  { to: "/defense", label: "Defense Center", icon: Shield },
  { to: "/labeling", label: "Labeling Tasks", icon: Tag },
  { to: "/evaluation", label: "Evaluation Metrics", icon: BarChart3 },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/settings", label: "System Settings", icon: Settings },
];

export default function DashboardLayout({
  wsConnected,
  captureRunning,
}: {
  wsConnected: boolean;
  captureRunning: boolean;
}) {
  const { user, logout } = useAuth();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  return (
    <div className="min-h-screen flex bg-[#060b14] text-slate-100">
      {/* Mobile overlay */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 bg-black/60 z-30 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 w-64 bg-[#09101d] border-r border-[#1e2d4a] flex flex-col transition-transform duration-200 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"
        }`}
      >
        <div className="h-16 px-4 flex items-center justify-between border-b border-[#1e2d4a]">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-400/40 flex items-center justify-center">
              <Shield className="w-4 h-4 text-cyan-400" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-wider text-slate-100">SENTINEL-X</div>
              <div className="text-[10px] font-mono text-cyan-400">SOC INTELLIGENCE</div>
            </div>
          </div>
          <button
            className="lg:hidden text-slate-400 hover:text-slate-100"
            onClick={() => setSidebarOpen(false)}
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto py-3 px-2.5 space-y-1">
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              onClick={() => setSidebarOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs font-medium transition-colors ${
                  isActive
                    ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                    : "text-slate-400 hover:text-slate-100 hover:bg-[#111c32]"
                }`
              }
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="p-3 border-t border-[#1e2d4a] text-[11px] text-slate-400 space-y-1">
          <div className="flex items-center justify-between">
            <span>Operator</span>
            <span className="font-mono text-slate-200">{user?.username}</span>
          </div>
          <div className="flex items-center justify-between">
            <span>RBAC Role</span>
            <span className="font-mono uppercase px-1.5 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/20">
              {user?.role?.name}
            </span>
          </div>
        </div>
      </aside>

      {/* Main content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-[#09101d]/90 backdrop-blur border-b border-[#1e2d4a] px-4 lg:px-6 flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden p-1.5 rounded-lg border border-[#1e2d4a] text-slate-300"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="hidden sm:flex items-center gap-2 text-xs text-slate-400">
              <Database className="w-3.5 h-3.5 text-cyan-400" />
              <span>AI Multi-Agent Network Traffic Intelligence & Defense Platform</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono border ${
                captureRunning
                  ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                  : "bg-slate-800 text-slate-400 border-slate-700"
              }`}
            >
              <span className={`w-2 h-2 rounded-full ${captureRunning ? "bg-emerald-400 animate-ping" : "bg-slate-500"}`} />
              {captureRunning ? "CAPTURE ACTIVE" : "CAPTURE IDLE"}
            </span>

            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono border ${
                wsConnected
                  ? "bg-cyan-500/15 text-cyan-300 border-cyan-500/30"
                  : "bg-amber-500/15 text-amber-300 border-amber-500/30"
              }`}
            >
              <span className={`w-1.5 h-1.5 rounded-full ${wsConnected ? "bg-cyan-400" : "bg-amber-400"}`} />
              {wsConnected ? "WS LIVE" : "WS STANDBY"}
            </span>

            <button
              onClick={logout}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs text-slate-300 hover:text-white bg-[#111c32] hover:bg-[#192846] border border-[#1e2d4a] transition-colors"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Logout</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 overflow-x-hidden">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
