import React, { useCallback, useEffect, useState } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./hooks/useAuth";
import { useLiveWebSocket, type WSMessage } from "./hooks/useWebSocket";
import DashboardLayout from "./layouts/DashboardLayout";
import api from "./services/api";
import type { PacketItem } from "./types";

import LoginPage from "./pages/LoginPage";
import OverviewPage from "./pages/OverviewPage";
import LiveMonitoringPage from "./pages/LiveMonitoringPage";
import TrafficAnalysisPage from "./pages/TrafficAnalysisPage";
import PcapDatasetsPage from "./pages/PcapDatasetsPage";
import AgentSwarmPage from "./pages/AgentSwarmPage";
import DetectionCenterPage from "./pages/DetectionCenterPage";
import ThreatIntelPage from "./pages/ThreatIntelPage";
import DefenseCenterPage from "./pages/DefenseCenterPage";
import LabelingTasksPage from "./pages/LabelingTasksPage";
import EvaluationMetricsPage from "./pages/EvaluationMetricsPage";
import ReportsPage from "./pages/ReportsPage";
import SettingsPage from "./pages/SettingsPage";

function ProtectedApp() {
  const { user, token, loading } = useAuth();
  const [livePackets, setLivePackets] = useState<PacketItem[]>([]);
  const [captureRunning, setCaptureRunning] = useState(false);
  const [liveTick, setLiveTick] = useState(0);

  const refreshCaptureStatus = useCallback(async () => {
    if (!token) return;
    try {
      const res = await api.get<{ is_running: boolean }>("/monitoring/status");
      setCaptureRunning(res.data.is_running);
    } catch {
      // ignore if not authenticated yet
    }
  }, [token]);

  useEffect(() => {
    refreshCaptureStatus();
  }, [refreshCaptureStatus]);

  const handleWsMessage = useCallback((msg: WSMessage) => {
    if (msg.type === "live_traffic") {
      const payload = msg.data as { packets?: PacketItem[] };
      if (payload?.packets?.length) {
        setLivePackets(payload.packets);
        setLiveTick((t) => t + 1);
      }
    } else if (msg.type === "detection_alert" || msg.type === "agent_update" || msg.type === "defense_update") {
      setLiveTick((t) => t + 1);
    }
  }, []);

  const { connected } = useLiveWebSocket(token, handleWsMessage);

  if (loading) {
    return (
      <div className="min-h-screen bg-[#060b14] flex items-center justify-center text-sm text-slate-400">
        Initializing SENTINEL-X Security Operations Center...
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" replace />;
  }

  return (
    <Routes>
      <Route element={<DashboardLayout wsConnected={connected} captureRunning={captureRunning} />}>
        <Route path="/" element={<OverviewPage liveTick={liveTick} />} />
        <Route
          path="/live"
          element={
            <LiveMonitoringPage
              livePackets={livePackets}
              captureRunning={captureRunning}
              onStatusChange={refreshCaptureStatus}
            />
          }
        />
        <Route path="/traffic" element={<TrafficAnalysisPage />} />
        <Route path="/pcap" element={<PcapDatasetsPage />} />
        <Route path="/agents" element={<AgentSwarmPage />} />
        <Route path="/detections" element={<DetectionCenterPage />} />
        <Route path="/threat-intel" element={<ThreatIntelPage />} />
        <Route path="/defense" element={<DefenseCenterPage />} />
        <Route path="/labeling" element={<LabelingTasksPage />} />
        <Route path="/evaluation" element={<EvaluationMetricsPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/*" element={<ProtectedApp />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
