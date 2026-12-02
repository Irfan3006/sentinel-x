export type ModuleOperationalStatus =
  | "REAL IMPLEMENTATION"
  | "SIMULATION"
  | "NOT CONFIGURED"
  | "ERROR";

export type TrafficLabel =
  | "BENIGN"
  | "DOS"
  | "DDOS"
  | "PORT_SCAN"
  | "BRUTE_FORCE"
  | "BOTNET"
  | "WEB_ATTACK"
  | "UNKNOWN";

export type SeverityLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface User {
  id: string;
  username: string;
  email: string;
  full_name: string;
  is_active: boolean;
  role: { id: string; name: string; description: string };
}

export interface ModuleStatusEntry {
  status: ModuleOperationalStatus;
  detail: string;
  [key: string]: unknown;
}

export interface OverviewResponse {
  kpis: {
    total_packets: number;
    total_flows: number;
    normal_traffic: number;
    malicious_traffic: number;
    active_alerts: number;
    blocked_ips: number;
    active_agents: number;
    total_agents: number;
  };
  charts: {
    timeline: Array<{ time: string; benign: number; malicious: number; packets: number }>;
    benign_vs_malicious: Array<{ name: string; value: number }>;
    attack_distribution: Array<{ name: string; value: number }>;
    protocol_distribution: Array<{ name: string; value: number }>;
    severity_distribution: Array<{ name: string; value: number }>;
  };
  recent_incidents: Array<{
    id: string;
    attack_category: string;
    src_ip: string;
    dst_ip: string;
    severity: string;
    confidence: number;
    summary: string;
    detected_at: string;
    data_source: string;
    investigation_status: string;
  }>;
  recent_sessions: CaptureSession[];
  capture_status: {
    is_running: boolean;
    active_session_id: string | null;
    buffered_packets: number;
    total_captured_in_run: number;
  };
  module_statuses: Record<string, ModuleStatusEntry>;
}

export interface NetworkInterfaceItem {
  id: string;
  name: string;
  display_name: string;
  description: string;
  ip_address: string | null;
  mac_address: string | null;
  is_up: boolean;
  is_loopback: boolean;
  is_authorized: boolean;
  speed_mbps: number | null;
  metadata_json: Record<string, unknown>;
}

export interface CaptureSession {
  id: string;
  name: string;
  mode: string;
  data_source: string;
  interface_name?: string | null;
  source_filename?: string | null;
  status: string;
  progress_pct?: number;
  total_packets: number;
  total_flows: number;
  benign_count?: number;
  malicious_count: number;
  anomaly_count?: number;
  started_at: string;
  ended_at?: string | null;
  error_message?: string | null;
}

export interface PacketItem {
  id: string;
  session_id: string;
  packet_number: number;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: number | null;
  dst_port: number | null;
  protocol: string;
  length: number;
  tcp_flags: string | null;
  info_summary: string;
  predicted_label: string;
  severity: string;
  is_suspicious: boolean;
  data_source: string;
}

export interface FlowItem {
  id: string;
  session_id: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  duration_sec: number;
  packet_count: number;
  byte_count: number;
  packets_per_sec: number;
  bytes_per_sec: number;
  avg_packet_size: number;
  syn_count: number;
  ack_count: number;
  rst_count: number;
  unique_dst_ports_by_src: number;
  predicted_label: string;
  confidence: number;
  anomaly_score: number;
  severity: string;
  is_anomaly: boolean;
  data_source: string;
  start_time: string;
}

export interface DetectionItem {
  id: string;
  session_id: string | null;
  flow_id: string | null;
  attack_category: string;
  src_ip: string;
  dst_ip: string;
  src_port: number | null;
  dst_port: number | null;
  protocol: string;
  confidence: number;
  severity: string;
  detection_source: string;
  assigned_agent: string;
  investigation_status: string;
  summary: string;
  evidence_json: Record<string, unknown>;
  detected_at: string;
  data_source: string;
}

export interface ThreatIntelItem {
  id: string;
  indicator: string;
  indicator_type: string;
  threat_category: string;
  confidence: number;
  severity: string;
  intel_origin: string;
  is_verified: boolean;
  hit_count: number;
  first_seen_at: string;
  last_seen_at: string;
  notes: string;
  metadata_json: Record<string, unknown>;
}

export interface AgentItem {
  id: string;
  name: string;
  agent_type: string;
  role: string;
  description: string;
  status: string;
  is_enabled: boolean;
  worker_concurrency: number;
  current_task: string | null;
  last_execution_at: string | null;
  last_duration_ms: number | null;
  last_success: boolean | null;
  total_executions: number;
}

export interface AgentTaskItem {
  id: string;
  agent_id: string;
  session_id: string | null;
  task_type: string;
  status: string;
  duration_ms: number | null;
  started_at: string | null;
  completed_at: string | null;
  output_payload: Record<string, unknown>;
  error_message: string | null;
}

export interface AgentLogItem {
  id: string;
  source_agent: string;
  target_agent: string | null;
  level: string;
  message: string;
  logged_at: string;
}

export interface FirewallRuleItem {
  id: string;
  target_ip: string;
  target_port: number | null;
  protocol: string;
  action_type: string;
  backend_driver: string;
  is_dry_run: boolean;
  status: string;
  severity: string;
  reason: string;
  proposed_by_agent: string;
  approved_at: string | null;
  applied_at: string | null;
  expires_at: string | null;
  command_preview: string;
  verification_status: string;
  created_at: string;
}

export interface DefenseActionItem {
  id: string;
  rule_id: string | null;
  action_type: string;
  target_ip: string;
  backend_driver: string;
  is_dry_run: boolean;
  execution_status: string;
  command_executed: string;
  output_message: string;
  executed_at: string;
}

export interface LabelingTaskItem {
  id: string;
  flow_id: string | null;
  session_id: string | null;
  features_snapshot: Record<string, unknown>;
  predicted_label: string;
  confidence_score: number;
  explanation: string;
  assigned_agent: string;
  ground_truth_label: string | null;
  ground_truth_source: string | null;
  review_status: string;
  reviewed_at: string | null;
  history_json: Array<Record<string, unknown>>;
  created_at: string;
}

export interface EvaluationResultItem {
  id: string;
  name: string;
  model_id: string | null;
  session_id: string | null;
  evaluation_mode: string;
  data_source: string;
  sample_count: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  labels_order: string[];
  confusion_matrix: number[][];
  per_class_metrics: Record<
    string,
    { tp: number; fp: number; tn: number; fn: number; precision: number; recall: number; f1_score: number; support: number }
  >;
  notes: string;
  created_at: string;
}

export interface MLModelItem {
  id: string;
  name: string;
  algorithm: string;
  version: string;
  dataset_source: string;
  is_active: boolean;
  feature_columns: string[];
  class_labels: string[];
  hyperparameters: Record<string, unknown>;
  training_metrics: Record<string, unknown>;
  train_samples: number;
  test_samples: number;
  created_at: string;
}

export interface ReportItem {
  id: string;
  report_code: string;
  title: string;
  session_id: string | null;
  traffic_source: string;
  source_identifier: string;
  total_packets: number;
  total_flows: number;
  benign_count: number;
  malicious_count: number;
  anomaly_count: number;
  summary_json: Record<string, unknown>;
  created_at: string;
}

export interface SystemSettingItem {
  id: string;
  key: string;
  value: unknown;
  category: string;
  description: string;
  updated_at: string;
}

export interface AuditLogItem {
  id: string;
  username: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  status: string;
  details_json: Record<string, unknown>;
  created_at: string;
}
